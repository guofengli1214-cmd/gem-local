import http from 'node:http';
import { AuditLogger } from './audit.mjs';
import { ApprovalManager } from './approval/manager.mjs';
import { createTtyApprover, sendDesktopNotification } from './approval/notify.mjs';
import { createAdminUiHandler } from './approval/web-ui.mjs';
import { loadConfig } from './config.mjs';
import { CronScheduler } from './jobs/cron-scheduler.mjs';
import { BashRunner } from './mcp/bash-runner.mjs';
import { BrowserController } from './mcp/browser.mjs';
import { createClipboardManager } from './mcp/clipboard.mjs';
import { createMcpHandler } from './mcp/protocol.mjs';
import { createToolDispatcher } from './mcp/tools.mjs';
import { createOAuthHandler } from './oauth/routes.mjs';
import { OAuthStore } from './oauth/store.mjs';

function tryListen(server, port, host) {
  return new Promise((resolve, reject) => {
    const onErr = (err) => reject(err);
    server.once('error', onErr);
    server.listen(port, host, () => {
      server.removeListener('error', onErr);
      resolve(server.address());
    });
  });
}

async function listenWithFallback(server, preferredPort, host, { strictPorts = false, avoidPorts = [] } = {}) {
  const avoid = new Set(avoidPorts.filter((p) => Number.isInteger(p) && p > 0));
  if (preferredPort === 0) {
    const addr = await tryListen(server, 0, host);
    return { port: addr.port, requestedPort: 0, fallback: false };
  }
  try {
    const addr = await tryListen(server, preferredPort, host);
    return { port: addr.port, requestedPort: preferredPort, fallback: false };
  } catch (err) {
    if (err.code !== 'EADDRINUSE' || strictPorts) {
      throw err;
    }
  }
  for (let p = preferredPort + 1; p <= Math.min(65535, preferredPort + 50); p += 1) {
    if (avoid.has(p)) continue;
    try {
      const addr = await tryListen(server, p, host);
      return { port: addr.port, requestedPort: preferredPort, fallback: true };
    } catch (err) {
      if (err.code !== 'EADDRINUSE') throw err;
    }
  }
  const addr = await tryListen(server, 0, host);
  return { port: addr.port, requestedPort: preferredPort, fallback: true };
}

export function formatStartupBanner(server, pairing) {
  const { config } = server;
  const lines = ['=== gem-local started ==='];
  lines.push(`Config:          ${config.configPath}`);

  if (config.public_url_configured) {
    lines.push(`Public MCP URL:  ${config.public_url}/mcp`);
  } else {
    lines.push(`Public MCP URL:  (NOT CONFIGURED — see warning below)`);
  }

  lines.push(
    `Local MCP Bind:  http://${config.mcp_host}:${server.mcpPort}/mcp${server.mcpPortFallback ? `  (port ${server.requestedMcpPort} in use; auto-selected ${server.mcpPort})` : ''}`,
  );
  lines.push(
    `Admin Web UI:    ${server.adminUrl}${server.adminPortFallback ? `  (port ${server.requestedAdminPort} in use; auto-selected ${server.adminPort})` : ''}`,
  );
  if (pairing?.code) {
    lines.push(`Pairing Code:    ${pairing.code}  (valid 10 min, one-time use)`);
  }
  lines.push(`Tunnel Mode:     ${config.tunnel.type}${config.tunnel.enabled ? ' (watchdog enabled)' : ' (manual/disabled)'}`);
  lines.push(`Allowed Roots:   ${config.allowed_roots.length ? config.allowed_roots.map((r) => `[${r.mode}] ${r.path}`).join(', ') : '(none)'}`);
  lines.push(`Approval Mode:   ${config.approval_enabled ? 'enabled (per-item approval)' : 'disabled (auto-execute; hard-deny still active)'}`);
  lines.push(`Trust Rules:     paused=${config.trust_rules.paused}, write_edit_dirs=${config.trust_rules.write_edit_dirs.length}, readonly_enabled=${config.trust_rules.readonly_commands.enabled}, prefixes=${config.trust_rules.command_prefixes.length}`);
  lines.push(`Audit Log:       ${config.auditPath}`);

  if (!config.public_url_configured) {
    lines.push('');
    lines.push('WARNING: public_url is not configured (or is still a placeholder/localhost URL).');
    lines.push('Gemini Web Custom Connected Apps requires a public HTTPS URL.');
    lines.push(`Expose http://127.0.0.1:${server.mcpPort} via a tunnel (tailscale_funnel / cloudflare_tunnel / ngrok), then set in config.json:`);
    lines.push('  "public_url": "https://<your-tunnel-domain>"');
  }
  if (server.mcpPortFallback || server.adminPortFallback) {
    lines.push('');
    lines.push('NOTE: One or more default ports were busy, so gem-local automatically picked a free port.');
    lines.push('To pin ports instead, set "mcp_port" / "admin_port" (and optionally "strict_ports": true) in config.json.');
  }
  lines.push('Press Ctrl+C to stop.');
  return lines.join('\n');
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

export async function createGemLocalServer({
  configPath,
  dataDir,
  enableTty = false,
  enableNotify = false,
  allowShortTimeout = false,
  logRequests = false,
  logger = null,
  clipboardBackend = null,
  cronTickIntervalMs = 15_000,
}) {
  const emitLog = typeof logger === 'function'
    ? logger
    : (logRequests ? (msg) => console.log(`${new Date().toISOString()} ${msg}`) : null);

  const config = await loadConfig(configPath, { dataDir, allowShortTimeout });
  const audit = new AuditLogger(config.auditPath);
  await audit.init();

  const oauthStore = new OAuthStore(config.oauthStorePath, config.pairingPath);
  await oauthStore.load();

  const approval = new ApprovalManager(config, {
    onNotify: enableNotify
      ? (item) => {
          const prefix = item.risk_level === 'high_risk' ? '⚠️ 高危审批' : 'gem-local 审批请求';
          sendDesktopNotification(prefix, `${item.title}\n${item.summary || ''}`);
        }
      : null,
  });

  const ttyApprover = enableTty ? createTtyApprover(approval) : { close() {} };
  const bashRunner = new BashRunner(config);
  const clipboard = createClipboardManager({ backendOverride: clipboardBackend });
  const cronScheduler = new CronScheduler({
    cronPath: config.cronPath,
    config,
    bashRunner,
    audit,
    tickIntervalMs: cronTickIntervalMs,
  });
  await cronScheduler.init();
  const browser = new BrowserController(config);
  const dispatcher = createToolDispatcher({
    config,
    approval,
    bashRunner,
    audit,
    clipboard,
    cronScheduler,
    browser,
  });
  const mcpHandler = createMcpHandler({ dispatcher });
  const oauthHandler = createOAuthHandler({ config, store: oauthStore, audit, logger: emitLog });
  const adminUi = createAdminUiHandler({ config, manager: approval, audit, oauthStore });

  const mcpServer = http.createServer(async (req, res) => {
    const reqStart = Date.now();
    let parsedUrl = null;
    if (emitLog) {
      res.on('finish', () => {
        const pathname = parsedUrl ? parsedUrl.pathname : String(req.url || '/').split('?')[0];
        let extra = '';
        if (parsedUrl && req.method === 'GET' && pathname === '/oauth/authorize') {
          const q = parsedUrl.searchParams;
          extra = ` client_id=${q.get('client_id') || '-'} redirect_uri=${q.get('redirect_uri') || '-'} ccm=${q.get('code_challenge_method') || '-'} has_state=${q.has('state')} state_len=${(q.get('state') || '').length} resource=${q.get('resource') || '-'}`;
        }
        emitLog(`[http] ${req.method} ${pathname} -> ${res.statusCode} (${Date.now() - reqStart}ms)${extra}`);
      });
    }
    try {
      const base = config.public_url || `http://${config.mcp_host}:${actualMcpPort || config.mcp_port}`;
      parsedUrl = new URL(req.url || '/', base);
      const url = parsedUrl;

      if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname === '/healthz') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(req.method === 'HEAD' ? undefined : JSON.stringify({ ok: true, name: 'gem-local' }));
        return;
      }

      const handledOAuth = await oauthHandler.handleRequest(req, res, url);
      if (handledOAuth) return;

      if (url.pathname === '/mcp') {
        const auth = oauthHandler.authenticateBearer(req, res);
        if (!auth) return;
        await mcpHandler.handleRequest(req, res, { client_id: auth.client_id });
        return;
      }

      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'not_found' }));
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'internal_error', message: err.message }));
      } else {
        res.end();
      }
    }
  });

  const adminServer = http.createServer(async (req, res) => {
    try {
      await adminUi.handleRequest(req, res);
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'internal_error', message: err.message }));
      }
    }
  });

  let actualMcpPort = config.mcp_port;
  const mcpBind = await listenWithFallback(mcpServer, config.mcp_port, config.mcp_host, {
    strictPorts: config.strict_ports,
    avoidPorts: [config.admin_port],
  });
  actualMcpPort = mcpBind.port;
  const adminBind = await listenWithFallback(adminServer, config.admin_port, config.admin_host, {
    strictPorts: config.strict_ports,
    avoidPorts: [mcpBind.port],
  });
  browser.setExcludePorts([mcpBind.port, adminBind.port]);

  let closed = false;
  async function close() {
    if (closed) return;
    closed = true;
    approval.cancelAll();
    ttyApprover.close();
    adminUi.close();
    cronScheduler.stop();
    bashRunner.killAll();
    await Promise.all([closeServer(mcpServer), closeServer(adminServer)]);
  }

  return {
    config,
    audit,
    oauthStore,
    approval,
    bashRunner,
    cronScheduler,
    browser,
    adminToken: adminUi.adminToken,
    mcpPort: mcpBind.port,
    adminPort: adminBind.port,
    requestedMcpPort: mcpBind.requestedPort,
    requestedAdminPort: adminBind.requestedPort,
    mcpPortFallback: mcpBind.fallback,
    adminPortFallback: adminBind.fallback,
    mcpUrl: `http://${config.mcp_host}:${mcpBind.port}/mcp`,
    adminUrl: `http://${config.admin_host}:${adminBind.port}/?token=${adminUi.adminToken}`,
    close,
  };
}
