import crypto from 'node:crypto';
import { saveConfig, validateTrustRules } from '../config.mjs';
import { timingSafeEqualStr } from '../oauth/store.mjs';
import { validateTrustWriteDir } from '../security/path-guard.mjs';

const COOKIE_NAME = 'gem_local_admin';

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(data));
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const c of req) {
    total += c.length;
    if (total > 256 * 1024) throw new Error('body too large');
    chunks.push(c);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return text ? JSON.parse(text) : {};
}

function isAllowedOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const u = new URL(origin);
    return u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost');
  } catch {
    return false;
  }
}

function renderDashboardHtml() {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>gem-local 本地审批与信任规则</title>
<style>
  :root {
    --bg: #0f1115; --card: #171a21; --line: #272c37; --text: #e6e9ef; --muted: #98a2b3;
    --blue: #2f81f7; --green: #2ea043; --red: #f85149; --amber: #d29922; --chip: #202531;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }
  header { display: flex; justify-content: space-between; align-items: center; padding: 14px 20px; border-bottom: 1px solid var(--line); background: #13161c; position: sticky; top: 0; z-index: 10; flex-wrap: wrap; gap: 10px; }
  h1 { margin: 0; font-size: 16px; }
  .sub { font-size: 12px; color: var(--muted); }
  main { max-width: 1080px; margin: 0 auto; padding: 20px; display: grid; gap: 18px; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px; }
  .card h2 { margin: 0 0 12px; font-size: 15px; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  button { border: 0; border-radius: 7px; padding: 7px 12px; font-size: 13px; font-weight: 600; cursor: pointer; background: var(--chip); color: var(--text); }
  button:hover { filter: brightness(1.12); }
  .btn-approve { background: var(--green); color: #fff; }
  .btn-deny { background: var(--red); color: #fff; }
  .btn-primary { background: var(--blue); color: #fff; }
  .btn-amber { background: var(--amber); color: #111; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .pending-item { border: 1px solid var(--line); border-radius: 8px; padding: 12px; margin-bottom: 10px; background: #11141a; }
  .pending-item.high { border-color: var(--red); }
  .badge { display: inline-block; font-size: 11px; padding: 2px 7px; border-radius: 999px; background: var(--chip); color: var(--muted); }
  .badge.high { background: rgba(248,81,73,.2); color: #ff8b85; }
  .badge.ok { background: rgba(46,160,67,.2); color: #7ee787; }
  .badge.warn { background: rgba(210,153,34,.2); color: #f2cc60; }
  pre { margin: 8px 0; padding: 10px; background: #0b0d12; border: 1px solid #222630; border-radius: 6px; overflow: auto; max-height: 280px; font-size: 12px; white-space: pre-wrap; word-break: break-word; }
  input[type=text], textarea { width: 100%; background: #0c0e13; color: var(--text); border: 1px solid #303746; border-radius: 7px; padding: 8px 10px; font-size: 13px; }
  textarea { min-height: 82px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 14px; }
  .pair-box { font-family: ui-monospace, monospace; font-size: 18px; letter-spacing: 2px; color: #7ee787; padding: 6px 12px; background: #0d1a12; border: 1px solid #1f5c31; border-radius: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 7px 6px; border-bottom: 1px solid #222732; vertical-align: top; }
  th { color: var(--muted); font-weight: 600; }
  .muted { color: var(--muted); font-size: 12px; }
  .msg { font-size: 12px; padding: 6px 10px; border-radius: 6px; display: none; }
  .msg.show { display: inline-block; }
  .msg.err { background: rgba(248,81,73,.18); color: #ff9c97; }
  .msg.ok { background: rgba(46,160,67,.18); color: #8ce99a; }
  .roots li { margin: 4px 0; font-family: ui-monospace, monospace; font-size: 12px; }
  label.check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; }
</style>
</head>
<body>
<header>
  <div>
    <h1>gem-local 本地审批面板</h1>
    <div class="sub">仅监听本机回环地址 · OAuth / 目录白名单 / 危险命令硬拒绝 / 审计日志始终生效</div>
  </div>
  <div class="row">
    <span id="connStatus" class="badge">连接中…</span>
    <span id="modeBadge" class="badge"></span>
    <button id="toggleModeBtn" class="btn-primary">切换审批模式</button>
    <span id="pauseBadge" class="badge"></span>
    <button id="togglePauseBtn" class="btn-amber">一键暂停全部放行</button>
    <button id="genPairBtn" class="btn-primary">生成配对码</button>
  </div>
</header>
<main>
  <div id="pairCard" class="card" style="display:none">
    <div class="row" style="justify-content:space-between">
      <div><b>OAuth 一次性配对码</b> <span class="muted">（10 分钟有效，用完即作废）</span></div>
      <div class="pair-box" id="pairCode">-</div>
    </div>
  </div>

  <section class="card">
    <h2>待审批请求 <span id="pendingCount" class="badge">0</span></h2>
    <div id="pendingList" class="muted">暂无待审批操作。</div>
  </section>

  <section class="card">
    <h2>
      <span>信任规则管理（写入 config.json）</span>
      <span id="ruleMsg" class="msg"></span>
    </h2>
    <p class="muted" style="margin-top:0">规则默认全部关闭/为空。命中后仍会写入 <code>data/audit.jsonl</code> 并标注命中规则。高危命令（<code>rm</code>、<code>sudo</code>、<code>chmod</code>、<code>git push --force</code>、系统路径等）与任何带 <code>&amp;&amp;</code>/<code>|</code>/<code>;</code>/<code>$(</code>/重定向的命令永远强制逐条审批。</p>
    <div class="grid2">
      <div>
        <label><b>1. 允许免审 write/edit 的目录</b> <span class="muted">（每行一个绝对路径，必须位于 rw 白名单内）</span></label>
        <textarea id="writeEditDirs" placeholder="/path/to/writable/project"></textarea>
      </div>
      <div>
        <label><b>2. 自定义命令前缀免审</b> <span class="muted">（每行一个前缀，禁用裸 shell/解释器/高危词）</span></label>
        <textarea id="commandPrefixes" placeholder="npm test&#10;node --test&#10;pytest"></textarea>
      </div>
    </div>
    <div style="margin-top:12px">
      <div class="row" style="margin-bottom:6px">
        <label class="check"><input type="checkbox" id="roEnabled"> <b>3. 启用只读命令预设免审</b></label>
      </div>
      <textarea id="roCommands" placeholder="每行一个只读命令前缀"></textarea>
    </div>
    <div class="row" style="margin-top:12px">
      <button id="saveRulesBtn" class="btn-primary">保存信任规则</button>
      <span class="muted">当前白名单根目录：</span>
      <ul id="rootsList" class="roots" style="margin:0; padding-left:18px; display:flex; gap:14px; flex-wrap:wrap; list-style:none;"></ul>
    </div>
  </section>

  <section class="card">
    <h2>最近审计日志（data/audit.jsonl）</h2>
    <div style="overflow:auto">
      <table>
        <thead>
          <tr><th>时间</th><th>事件/工具</th><th>参数摘要</th><th>结论</th><th>通道/命中规则</th></tr>
        </thead>
        <tbody id="auditBody"></tbody>
      </table>
    </div>
  </section>
</main>
<script>
const $ = (id) => document.getElementById(id);
let state = { approval_enabled: false, pending: [], trust_rules: null, allowed_roots: [], audit: [] };

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showRuleMsg(text, isErr) {
  const el = $('ruleMsg');
  el.textContent = text;
  el.className = 'msg show ' + (isErr ? 'err' : 'ok');
  setTimeout(() => { el.className = 'msg'; }, 4000);
}

function renderPending() {
  const list = state.pending || [];
  $('pendingCount').textContent = String(list.length);
  if (!list.length) {
    $('pendingList').innerHTML = '<div class="muted">暂无待审批操作。</div>';
    return;
  }
  const now = Date.now();
  $('pendingList').innerHTML = list.map((p) => {
    const left = Math.max(0, Math.ceil((p.expires_at - now) / 1000));
    const isHigh = p.risk_level === 'high_risk';
    const risks = (p.risk_reasons || []).length
      ? '<div style="margin:6px 0;color:#ff8b85;font-size:12px;">风险提示：' + esc(p.risk_reasons.join('；')) + '</div>'
      : '';
    return \`<div class="pending-item \${isHigh ? 'high' : ''}">
      <div class="row" style="justify-content:space-between">
        <div class="row">
          <span class="badge \${isHigh ? 'high' : ''}">\${isHigh ? '高危必审' : esc(p.tool)}</span>
          <b>\${esc(p.title)}</b>
        </div>
        <span class="badge warn" data-exp="\${p.expires_at}">剩余 \${left}s</span>
      </div>
      \${p.summary ? '<div class="muted" style="margin-top:6px;">' + esc(p.summary) + '</div>' : ''}
      \${risks}
      \${p.detail ? '<pre>' + esc(p.detail) + '</pre>' : ''}
      <div class="row" style="margin-top:8px">
        <button class="btn-approve" onclick="decide('\${esc(p.id)}', true)">批准</button>
        <button class="btn-deny" onclick="decide('\${esc(p.id)}', false)">拒绝</button>
      </div>
    </div>\`;
  }).join('');
}

function renderMode() {
  const enabled = Boolean(state.approval_enabled);
  $('modeBadge').textContent = enabled ? '审批模式（逐项审批）' : '无审核模式（直接执行）';
  $('modeBadge').className = 'badge ' + (enabled ? 'ok' : 'warn');
  $('toggleModeBtn').textContent = enabled ? '切为无审核模式' : '启用人工审批';
}

function renderRules() {
  const r = state.trust_rules;
  if (!r) return;
  const paused = Boolean(r.paused);
  $('pauseBadge').textContent = paused ? '放行已暂停' : '规则可生效';
  $('pauseBadge').className = 'badge ' + (paused ? 'warn' : 'ok');
  $('togglePauseBtn').textContent = paused ? '恢复信任规则' : '一键暂停全部放行';
  $('writeEditDirs').value = (r.write_edit_dirs || []).join('\\n');
  $('commandPrefixes').value = (r.command_prefixes || []).join('\\n');
  $('roEnabled').checked = Boolean(r.readonly_commands?.enabled);
  $('roCommands').value = (r.readonly_commands?.commands || []).join('\\n');

  $('rootsList').innerHTML = (state.allowed_roots || []).map((x) =>
    \`<li>[\${esc(x.mode)}] \${esc(x.path)}</li>\`
  ).join('') || '<li class="muted">（空）</li>';
}

function renderAudit() {
  const rows = state.audit || [];
  $('auditBody').innerHTML = rows.map((a) => {
    const t = (a.ts || '').replace('T', ' ').slice(0, 19);
    const what = a.tool ? a.tool : a.event;
    const rule = a.matched_rule ? (' / ' + a.matched_rule.label) : '';
    const ch = (a.approver_channel || '-') + rule;
    const sum = JSON.stringify(a.params_summary || {});
    return \`<tr>
      <td style="white-space:nowrap">\${esc(t)}</td>
      <td><b>\${esc(what)}</b></td>
      <td style="max-width:340px;word-break:break-all;">\${esc(sum)}</td>
      <td><span class="badge \${a.decision?.startsWith('denied') ? 'high' : 'ok'}">\${esc(a.decision || '-')}</span></td>
      <td style="max-width:220px;word-break:break-word;">\${esc(ch)}</td>
    </tr>\`;
  }).join('') || '<tr><td colspan="5" class="muted">暂无记录</td></tr>';
}

async function fetchState() {
  const res = await fetch('/api/state', { credentials: 'same-origin' });
  if (!res.ok) return;
  state = await res.json();
  renderMode();
  renderPending();
  renderRules();
  renderAudit();
}

async function decide(id, approve) {
  const res = await fetch('/api/' + (approve ? 'approve' : 'deny') + '/' + encodeURIComponent(id), {
    method: 'POST', credentials: 'same-origin'
  });
  if (!res.ok) await fetchState();
}

$('toggleModeBtn').onclick = async () => {
  const approval_enabled = !state.approval_enabled;
  const res = await fetch('/api/approval-mode', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ approval_enabled }),
  });
  if (res.ok) {
    const data = await res.json();
    state.approval_enabled = data.approval_enabled;
    renderMode();
    showRuleMsg(approval_enabled ? '已启用逐项人工审批' : '已切换为无审核模式（硬拒绝仍生效）', false);
  } else {
    showRuleMsg('模式切换失败', true);
  }
};

$('togglePauseBtn').onclick = async () => {
  const paused = !state.trust_rules?.paused;
  const res = await fetch('/api/trust-rules/pause', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ paused }),
  });
  if (res.ok) {
    const data = await res.json();
    state.trust_rules = data.trust_rules;
    renderRules();
    showRuleMsg(paused ? '已暂停全部信任规则放行' : '已恢复信任规则', false);
  } else {
    showRuleMsg('操作失败', true);
  }
};

$('saveRulesBtn').onclick = async () => {
  const lines = (v) => v.split('\\n').map((s) => s.trim()).filter(Boolean);
  const payload = {
    paused: Boolean(state.trust_rules?.paused),
    write_edit_dirs: lines($('writeEditDirs').value),
    command_prefixes: lines($('commandPrefixes').value),
    readonly_commands: {
      enabled: $('roEnabled').checked,
      commands: lines($('roCommands').value),
    },
  };
  const res = await fetch('/api/trust-rules', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (res.ok) {
    state.trust_rules = data.trust_rules;
    renderRules();
    showRuleMsg('已保存并生效', false);
  } else {
    showRuleMsg(data.error || '保存失败', true);
  }
};

$('genPairBtn').onclick = async () => {
  const res = await fetch('/api/pair', { method: 'POST', credentials: 'same-origin' });
  if (res.ok) {
    const d = await res.json();
    $('pairCode').textContent = d.code;
    $('pairCard').style.display = 'block';
  }
};

setInterval(() => {
  const now = Date.now();
  document.querySelectorAll('[data-exp]').forEach((el) => {
    const left = Math.max(0, Math.ceil((Number(el.dataset.exp) - now) / 1000));
    el.textContent = '剩余 ' + left + 's';
  });
}, 1000);

function connectSse() {
  const es = new EventSource('/api/events');
  es.onopen = () => { $('connStatus').textContent = '实时已连接'; $('connStatus').className = 'badge ok'; };
  es.onerror = () => { $('connStatus').textContent = '重连中…'; $('connStatus').className = 'badge warn'; };
  es.addEventListener('pending_added', (e) => {
    const p = JSON.parse(e.data);
    state.pending = [...(state.pending || []).filter((x) => x.id !== p.id), p];
    renderPending();
  });
  es.addEventListener('pending_resolved', (e) => {
    const r = JSON.parse(e.data);
    state.pending = (state.pending || []).filter((x) => x.id !== r.id);
    renderPending();
  });
  es.addEventListener('mode_updated', (e) => {
    const d = JSON.parse(e.data);
    state.approval_enabled = Boolean(d.approval_enabled);
    renderMode();
  });
  es.addEventListener('rules_updated', (e) => {
    state.trust_rules = JSON.parse(e.data);
    renderRules();
  });
  es.addEventListener('audit_added', (e) => {
    const rec = JSON.parse(e.data);
    state.audit = [rec, ...(state.audit || [])].slice(0, 40);
    renderAudit();
  });
}

fetchState().then(connectSse);
</script>
</body>
</html>`;
}

export function createAdminUiHandler({ config, manager, audit, oauthStore }) {
  const adminToken = crypto.randomBytes(24).toString('base64url');
  const sseClients = new Set();

  function broadcast(event, data) {
    const msg = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of sseClients) {
      try {
        res.write(msg);
      } catch {
        sseClients.delete(res);
      }
    }
  }

  const offApproval = manager.onEvent((type, payload) => broadcast(type, payload));
  const offAudit = audit.onRecord((rec) => broadcast('audit_added', rec));

  const keepalive = setInterval(() => {
    for (const res of sseClients) {
      try {
        res.write(': keepalive\n\n');
      } catch {
        sseClients.delete(res);
      }
    }
  }, 15_000);
  keepalive.unref?.();

  function isAuthorized(req) {
    const headerTok = String(req.headers['x-admin-token'] || '');
    if (headerTok && timingSafeEqualStr(headerTok, adminToken)) return true;
    const cookies = parseCookies(req.headers.cookie);
    if (cookies[COOKIE_NAME] && timingSafeEqualStr(cookies[COOKIE_NAME], adminToken)) return true;
    return false;
  }

  async function handleRequest(req, res) {
    const url = new URL(req.url || '/', `http://127.0.0.1:${config.admin_port || 8788}`);
    const p = url.pathname;

    if (!isAllowedOrigin(req)) {
      sendJson(res, 403, { error: 'cross-origin request blocked' });
      return;
    }

    // Root HTML login/session handoff via ?token=<adminToken>
    if (req.method === 'GET' && p === '/') {
      const qTok = url.searchParams.get('token');
      if (qTok && timingSafeEqualStr(qTok, adminToken)) {
        res.writeHead(302, {
          Location: '/',
          'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(adminToken)}; HttpOnly; SameSite=Strict; Path=/`,
          'Cache-Control': 'no-store',
        });
        res.end();
        return;
      }
      if (!isAuthorized(req)) {
        res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end('<h3>Unauthorized. Open the admin URL printed in your gem-local terminal (includes ?token=...).</h3>');
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(renderDashboardHtml());
      return;
    }

    // All API & SSE endpoints require valid local admin token/cookie
    if (!isAuthorized(req)) {
      sendJson(res, 401, { error: 'unauthorized' });
      return;
    }

    if (req.method === 'GET' && p === '/api/state') {
      sendJson(res, 200, {
        approval_enabled: Boolean(config.approval_enabled),
        pending: manager.listPending(),
        trust_rules: config.trust_rules,
        allowed_roots: config.allowed_roots,
        audit: audit.readRecent(40),
      });
      return;
    }

    if (req.method === 'POST' && p === '/api/approval-mode') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        sendJson(res, 400, { error: 'invalid JSON' });
        return;
      }
      config.approval_enabled = Boolean(body.approval_enabled);
      await saveConfig(config.configPath, config);
      await audit.log({
        event: 'approval_mode_updated',
        decision: 'approved',
        approver_channel: 'web',
        params_summary: { approval_enabled: config.approval_enabled },
      });
      broadcast('mode_updated', { approval_enabled: config.approval_enabled });
      sendJson(res, 200, { approval_enabled: config.approval_enabled });
      return;
    }

    if (req.method === 'GET' && p === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-store',
        'Connection': 'keep-alive',
      });
      res.write(': connected\n\n');
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    }

    if (req.method === 'POST' && p.startsWith('/api/approve/')) {
      const id = decodeURIComponent(p.slice('/api/approve/'.length));
      const ok = manager.decide(id, true, 'web');
      sendJson(res, ok ? 200 : 404, { ok, id, decision: ok ? 'approved' : 'not_found' });
      return;
    }

    if (req.method === 'POST' && p.startsWith('/api/deny/')) {
      const id = decodeURIComponent(p.slice('/api/deny/'.length));
      const ok = manager.decide(id, false, 'web');
      sendJson(res, ok ? 200 : 404, { ok, id, decision: ok ? 'denied_user' : 'not_found' });
      return;
    }

    if (req.method === 'POST' && p === '/api/pair') {
      const pairing = await oauthStore.createPairingCode(600);
      await audit.log({ event: 'pairing_code_created', decision: 'approved', approver_channel: 'web' });
      sendJson(res, 200, pairing);
      return;
    }

    if (req.method === 'POST' && p === '/api/trust-rules/pause') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        sendJson(res, 400, { error: 'invalid JSON' });
        return;
      }
      config.trust_rules.paused = Boolean(body.paused);
      await saveConfig(config.configPath, config);
      await audit.log({
        event: 'trust_rules_updated',
        decision: 'approved',
        approver_channel: 'web',
        params_summary: { paused: config.trust_rules.paused },
      });
      broadcast('rules_updated', config.trust_rules);
      sendJson(res, 200, { trust_rules: config.trust_rules });
      return;
    }

    if (req.method === 'PUT' && p === '/api/trust-rules') {
      let body;
      try {
        body = await readJsonBody(req);
        const validated = validateTrustRules(body, config.allowed_roots);
        for (const d of validated.write_edit_dirs) {
          await validateTrustWriteDir(d, config);
        }
        config.trust_rules = validated;
        await saveConfig(config.configPath, config);
      } catch (err) {
        sendJson(res, 400, { error: err.message });
        return;
      }
      await audit.log({
        event: 'trust_rules_updated',
        decision: 'approved',
        approver_channel: 'web',
        params_summary: {
          paused: config.trust_rules.paused,
          write_edit_dirs: config.trust_rules.write_edit_dirs.length,
          readonly_enabled: config.trust_rules.readonly_commands.enabled,
          command_prefixes: config.trust_rules.command_prefixes.length,
        },
      });
      broadcast('rules_updated', config.trust_rules);
      sendJson(res, 200, { trust_rules: config.trust_rules });
      return;
    }

    sendJson(res, 404, { error: 'not_found' });
  }

  function close() {
    clearInterval(keepalive);
    offApproval();
    offAudit();
    for (const res of sseClients) {
      try {
        res.end();
      } catch {
        // ignore
      }
    }
    sseClients.clear();
  }

  return { adminToken, handleRequest, close };
}
