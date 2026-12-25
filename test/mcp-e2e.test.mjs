import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createGemLocalServer } from '../src/server.mjs';

let tmpDir;
let roDir;
let rwDir;
let server;
let mcpUrl;
let adminBase;
let accessToken;

async function mcpRpc(method, params = {}, accept = 'application/json') {
  const res = await fetch(mcpUrl, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
      Accept: accept,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: Math.floor(Math.random() * 1e6), method, params }),
  });
  assert.equal(res.status, 200);
  if (accept.includes('text/event-stream')) {
    const text = await res.text();
    const m = text.match(/data:\s*(\{[\s\S]*\})/);
    assert.ok(m, `expected SSE message data in: ${text}`);
    return JSON.parse(m[1]);
  }
  return res.json();
}

async function waitForPending(minCount = 1) {
  for (let i = 0; i < 60; i += 1) {
    const pending = server.approval.listPending();
    if (pending.length >= minCount) return pending;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('timed out waiting for pending approval');
}

async function adminFetch(p, opts = {}) {
  return fetch(`${adminBase}${p}`, {
    ...opts,
    headers: {
      'X-Admin-Token': server.adminToken,
      ...(opts.headers || {}),
    },
  });
}

before(async () => {
  tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gem-local-e2e-'));
  roDir = path.join(tmpDir, 'ro');
  rwDir = path.join(tmpDir, 'rw');
  await fs.mkdir(roDir, { recursive: true });
  await fs.mkdir(rwDir, { recursive: true });
  await fs.writeFile(path.join(roDir, 'readme.txt'), 'line1\nline2\nline3\nline4\n', 'utf8');
  await fs.writeFile(path.join(rwDir, 'demo.txt'), 'hello world\n', 'utf8');

  const cfgPath = path.join(tmpDir, 'config.json');
  await fs.writeFile(cfgPath, JSON.stringify({
    public_url: 'https://e2e.example.test',
    mcp_port: 0,
    admin_port: 0,
    approval_enabled: true,
    approval_timeout_sec: 0.6,
    bash: { shell: 'auto', foreground_timeout_ms: 400, max_output_bytes: 65536 },
    allowed_roots: [
      { path: roDir, mode: 'ro' },
      { path: rwDir, mode: 'rw' },
    ],
  }), 'utf8');

  server = await createGemLocalServer({
    configPath: cfgPath,
    dataDir: path.join(tmpDir, 'data'),
    allowShortTimeout: true,
  });
  mcpUrl = `http://127.0.0.1:${server.mcpPort}/mcp`;
  adminBase = `http://127.0.0.1:${server.adminPort}`;

  const { client } = await server.oauthStore.registerClient({
    client_name: 'E2E Client',
    redirect_uris: ['https://vertexaisearch.cloud.google.com/oauth-redirect'],
    token_endpoint_auth_method: 'none',
    dynamic: false,
  });
  const pair = await server.oauthStore.issueTokenPair({
    client_id: client.client_id,
    scope: 'mcp',
    resource: 'https://e2e.example.test/mcp',
    config: server.config,
  });
  accessToken = pair.access_token;
});

after(async () => {
  await server.close();
  await fs.rm(tmpDir, { recursive: true, force: true });
});

describe('MCP E2E', () => {
  it('initializes and exposes strictly 9 tools', async () => {
    const init = await mcpRpc('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    assert.equal(init.result.protocolVersion, '2025-11-25');
    const list = await mcpRpc('tools/list');
    assert.deepEqual(
      list.result.tools.map((t) => t.name).sort(),
      ['bash', 'browser', 'clipboard', 'cron', 'edit', 'process', 'read', 'search', 'write'],
    );
  });

  it('protects admin API against missing token and cross-origin requests', async () => {
    const noAuth = await fetch(`${adminBase}/api/state`);
    assert.equal(noAuth.status, 401);
    const cross = await adminFetch('/api/state', { headers: { Origin: 'https://evil.example' } });
    assert.equal(cross.status, 403);
    const ok = await adminFetch('/api/state');
    assert.equal(ok.status, 200);
  });

  it('reads files (with offset/limit) and lists directories inside ro root, rejects write in ro', async () => {
    const dirRes = await mcpRpc('tools/call', { name: 'read', arguments: { path: roDir } });
    const dirData = JSON.parse(dirRes.result.content[0].text);
    assert.equal(dirData.type, 'directory');
    assert.deepEqual(dirData.entries, ['readme.txt']);

    const fileRes = await mcpRpc('tools/call', { name: 'read', arguments: { path: path.join(roDir, 'readme.txt'), offset: 2, limit: 2 } });
    const fileData = JSON.parse(fileRes.result.content[0].text);
    assert.equal(fileData.content, 'line2\nline3');

    const roWrite = await mcpRpc('tools/call', { name: 'write', arguments: { path: path.join(roDir, 'x.txt'), content: 'nope' } });
    assert.equal(roWrite.result.isError, true);
    assert.match(roWrite.result.content[0].text, /read-only/i);
  });

  it('requires local approval for write/edit, supports timeout auto-deny, and SSE responses', async () => {
    const target = path.join(rwDir, 'new.txt');

    // Approve write via admin API over SSE
    const writePromise = mcpRpc('tools/call', { name: 'write', arguments: { path: target, content: 'alpha\nbeta\n' } }, 'text/event-stream');
    const [pendingWrite] = await waitForPending(1);
    const appRes = await adminFetch(`/api/approve/${pendingWrite.id}`, { method: 'POST' });
    assert.equal(appRes.status, 200);
    const writeDone = await writePromise;
    assert.equal(writeDone.result.isError, undefined);
    assert.equal(await fs.readFile(target, 'utf8'), 'alpha\nbeta\n');

    // Deny edit via admin API
    const editDenyPromise = mcpRpc('tools/call', { name: 'edit', arguments: { path: target, old_text: 'beta', new_text: 'gamma' } });
    const [pendingEdit] = await waitForPending(1);
    await adminFetch(`/api/deny/${pendingEdit.id}`, { method: 'POST' });
    const editDenied = await editDenyPromise;
    assert.equal(editDenied.result.isError, true);
    assert.match(editDenied.result.content[0].text, /denied_user/);

    // Timeout auto-deny
    const timeoutRes = await mcpRpc('tools/call', { name: 'edit', arguments: { path: target, old_text: 'beta', new_text: 'delta' } });
    assert.equal(timeoutRes.result.isError, true);
    assert.match(timeoutRes.result.content[0].text, /denied_timeout/);
    assert.equal(await fs.readFile(target, 'utf8'), 'alpha\nbeta\n');
  });

  it('supports trust rules management, pause toggle, and never overrides high-risk commands', async () => {
    // Reject forbidden prefix via API
    const badRule = await adminFetch('/api/trust-rules', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command_prefixes: ['bash'] }),
    });
    assert.equal(badRule.status, 400);

    // Save valid trust rules
    const saveRes = await adminFetch('/api/trust-rules', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        paused: false,
        write_edit_dirs: [rwDir],
        readonly_commands: { enabled: true, commands: ['echo', 'pwd'] },
        command_prefixes: [],
      }),
    });
    assert.equal(saveRes.status, 200);

    // Write inside rwDir is now auto-approved by rule (no human click needed)
    const trustedFile = path.join(rwDir, 'trusted.txt');
    const wRes = await mcpRpc('tools/call', { name: 'write', arguments: { path: trustedFile, content: 'auto!' } });
    const wData = JSON.parse(wRes.result.content[0].text);
    assert.equal(wData.decision, 'approved_by_rule');

    // Readonly command auto-approved
    const bRes = await mcpRpc('tools/call', { name: 'bash', arguments: { command: 'echo hello-trusted', cwd: rwDir } });
    const bData = JSON.parse(bRes.result.content[0].text);
    assert.equal(bData.status, 'exited');
    assert.match(bData.stdout, /hello-trusted/);

    // High-risk command STILL requires human approval (times out if ignored)
    const hrRes = await mcpRpc('tools/call', { name: 'bash', arguments: { command: 'rm trusted.txt', cwd: rwDir } });
    assert.equal(hrRes.result.isError, true);
    assert.match(hrRes.result.content[0].text, /denied_timeout/);

    // Pause trust rules -> echo now requires approval again
    const pauseRes = await adminFetch('/api/trust-rules/pause', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paused: true }),
    });
    assert.equal(pauseRes.status, 200);
    const pausedCmd = await mcpRpc('tools/call', { name: 'bash', arguments: { command: 'echo should-prompt', cwd: rwDir } });
    assert.equal(pausedCmd.result.isError, true);
    assert.match(pausedCmd.result.content[0].text, /denied_timeout/);
  });

  it('promotes long bash command to background, polls status without approval, and kills with approval', async () => {
    const startPromise = mcpRpc('tools/call', {
      name: 'bash',
      arguments: {
        command: process.platform === 'win32' ? 'Start-Sleep -Seconds 10' : 'sleep 10',
        cwd: rwDir,
        foreground_timeout_ms: 250,
      },
    });
    const [pendingStart] = await waitForPending(1);
    await adminFetch(`/api/approve/${pendingStart.id}`, { method: 'POST' });
    const started = JSON.parse((await startPromise).result.content[0].text);
    assert.equal(started.status, 'running');
    assert.equal(started.promoted_to_background, true);
    assert.ok(started.job_id);

    // Status polling requires NO approval
    const statusRes = await mcpRpc('tools/call', { name: 'bash', arguments: { action: 'status', job_id: started.job_id } });
    const statusData = JSON.parse(statusRes.result.content[0].text);
    assert.equal(statusData.status, 'running');

    // Kill requires approval
    const killPromise = mcpRpc('tools/call', { name: 'bash', arguments: { action: 'kill', job_id: started.job_id } });
    const [pendingKill] = await waitForPending(1);
    await adminFetch(`/api/approve/${pendingKill.id}`, { method: 'POST' });
    const killed = JSON.parse((await killPromise).result.content[0].text);
    assert.equal(killed.status, 'killed');
  });

  it('writes JSONL audit log with rule metadata and no plaintext secrets', async () => {
    const raw = await fs.readFile(server.config.auditPath, 'utf8');
    assert.equal(raw.includes(accessToken), false);
    const records = raw.trim().split('\n').map((l) => JSON.parse(l));
    assert.ok(records.some((r) => r.decision === 'approved_by_rule' && r.matched_rule?.type === 'write_edit_dir'));
    assert.ok(records.some((r) => r.decision === 'auto_status'));
    assert.ok(records.some((r) => r.decision === 'denied_timeout'));
  });
});

describe('MCP E2E (default approval_enabled: false)', () => {
  let noApprovalTmp;
  let noApprovalRo;
  let noApprovalRw;
  let noApprovalServer;
  let noApprovalMcpUrl;
  let noApprovalAdminBase;
  let noApprovalToken;

  async function rpc(method, params = {}, token = noApprovalToken) {
    const res = await fetch(noApprovalMcpUrl, {
      method: 'POST',
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: Math.floor(Math.random() * 1e6), method, params }),
    });
    return { status: res.status, body: await res.json() };
  }

  before(async () => {
    noApprovalTmp = await fs.mkdtemp(path.join(os.tmpdir(), 'gem-local-auto-'));
    noApprovalRo = path.join(noApprovalTmp, 'ro');
    noApprovalRw = path.join(noApprovalTmp, 'rw');
    await fs.mkdir(noApprovalRo, { recursive: true });
    await fs.mkdir(noApprovalRw, { recursive: true });

    const cfgPath = path.join(noApprovalTmp, 'config.json');
    // Intentionally omit approval_enabled to assert default is false
    await fs.writeFile(cfgPath, JSON.stringify({
      public_url: 'https://auto.example.test',
      mcp_port: 0,
      admin_port: 0,
      bash: { shell: 'auto', foreground_timeout_ms: 400, max_output_bytes: 65536 },
      allowed_roots: [
        { path: noApprovalRo, mode: 'ro' },
        { path: noApprovalRw, mode: 'rw' },
      ],
    }), 'utf8');

    noApprovalServer = await createGemLocalServer({
      configPath: cfgPath,
      dataDir: path.join(noApprovalTmp, 'data'),
    });
    noApprovalMcpUrl = `http://127.0.0.1:${noApprovalServer.mcpPort}/mcp`;
    noApprovalAdminBase = `http://127.0.0.1:${noApprovalServer.adminPort}`;

    const { client } = await noApprovalServer.oauthStore.registerClient({
      client_name: 'Auto Mode Client',
      redirect_uris: ['https://vertexaisearch.cloud.google.com/oauth-redirect'],
      token_endpoint_auth_method: 'none',
      dynamic: false,
    });
    const pair = await noApprovalServer.oauthStore.issueTokenPair({
      client_id: client.client_id,
      scope: 'mcp',
      resource: 'https://auto.example.test/mcp',
      config: noApprovalServer.config,
    });
    noApprovalToken = pair.access_token;
  });

  after(async () => {
    await noApprovalServer.close();
    await fs.rm(noApprovalTmp, { recursive: true, force: true });
  });

  it('defaults approval_enabled to false and still requires OAuth Bearer auth', async () => {
    assert.equal(noApprovalServer.config.approval_enabled, false);
    const unauth = await rpc('tools/list', {}, '');
    assert.equal(unauth.status, 401);
  });

  it('executes write/edit/bash (including chained and non-destructive rm) directly without approval', async () => {
    const file = path.join(noApprovalRw, 'direct.txt');
    const w = await rpc('tools/call', { name: 'write', arguments: { path: file, content: 'one\ntwo\n' } });
    assert.equal(w.status, 200);
    assert.equal(JSON.parse(w.body.result.content[0].text).decision, 'auto_allowed');

    const e = await rpc('tools/call', { name: 'edit', arguments: { path: file, old_text: 'two', new_text: 'TWO' } });
    assert.equal(JSON.parse(e.body.result.content[0].text).decision, 'auto_allowed');
    assert.equal(await fs.readFile(file, 'utf8'), 'one\nTWO\n');

    const bPipe = await rpc('tools/call', {
      name: 'bash',
      arguments: { command: process.platform === 'win32' ? 'Write-Output hi' : 'echo hi | tr a-z A-Z', cwd: noApprovalRw },
    });
    const pipeData = JSON.parse(bPipe.body.result.content[0].text);
    assert.equal(pipeData.status, 'exited');
    assert.match(pipeData.stdout, /HI/i);

    const bRm = await rpc('tools/call', {
      name: 'bash',
      arguments: { command: process.platform === 'win32' ? 'Remove-Item direct.txt' : 'rm direct.txt', cwd: noApprovalRw },
    });
    assert.equal(JSON.parse(bRm.body.result.content[0].text).status, 'exited');
    assert.equal(noApprovalServer.approval.listPending().length, 0);

    // Background promote, status, and kill all work without approval prompts
    const bg = await rpc('tools/call', {
      name: 'bash',
      arguments: {
        command: process.platform === 'win32' ? 'Start-Sleep -Seconds 10' : 'sleep 10',
        cwd: noApprovalRw,
        foreground_timeout_ms: 250,
      },
    });
    const bgData = JSON.parse(bg.body.result.content[0].text);
    assert.equal(bgData.promoted_to_background, true);

    const st = await rpc('tools/call', { name: 'bash', arguments: { action: 'status', job_id: bgData.job_id } });
    assert.equal(JSON.parse(st.body.result.content[0].text).status, 'running');

    const k = await rpc('tools/call', { name: 'bash', arguments: { action: 'kill', job_id: bgData.job_id } });
    assert.equal(JSON.parse(k.body.result.content[0].text).status, 'killed');
  });

  it('still blocks ro writes, path traversal, self-protected paths, and dangerous commands', async () => {
    const roWrite = await rpc('tools/call', {
      name: 'write',
      arguments: { path: path.join(noApprovalRo, 'nope.txt'), content: 'x' },
    });
    assert.equal(roWrite.body.result.isError, true);
    assert.match(roWrite.body.result.content[0].text, /read-only/i);

    for (const cmd of ['rm -rf /', 'sudo ls', 'mkfs.ext4 /dev/sda1', 'cat config.json']) {
      const blocked = await rpc('tools/call', { name: 'bash', arguments: { command: cmd, cwd: noApprovalRw } });
      assert.equal(blocked.body.result.isError, true, `expected hard deny for: ${cmd}`);
      assert.match(blocked.body.result.content[0].text, /safety policy/i);
    }

    const auditRaw = await fs.readFile(noApprovalServer.config.auditPath, 'utf8');
    const records = auditRaw.trim().split('\n').map((l) => JSON.parse(l));
    assert.ok(records.some((r) => r.decision === 'auto_allowed' && r.approver_channel === 'approval_disabled'));
    assert.ok(records.some((r) => r.decision === 'denied_policy'));
  });

  it('allows toggling approval_enabled via admin API and persists to config.json', async () => {
    const onRes = await fetch(`${noApprovalAdminBase}/api/approval-mode`, {
      method: 'POST',
      headers: {
        'X-Admin-Token': noApprovalServer.adminToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ approval_enabled: true }),
    });
    assert.equal(onRes.status, 200);
    assert.equal((await onRes.json()).approval_enabled, true);
    const saved = JSON.parse(await fs.readFile(noApprovalServer.config.configPath, 'utf8'));
    assert.equal(saved.approval_enabled, true);
  });
});
