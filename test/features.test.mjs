import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import EventEmitter from 'node:events';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { isPublicUrlConfigured, normalizeConfig } from '../src/config.mjs';
import { BrowserController } from '../src/mcp/browser.mjs';
import { createClipboardManager } from '../src/mcp/clipboard.mjs';
import { extractPdfText, extractPdfTextPureJs } from '../src/mcp/media.mjs';
import { killUserProcess } from '../src/mcp/process-mgr.mjs';
import { formatMissingToolHint } from '../src/platform-hints.mjs';
import { createGemLocalServer, formatStartupBanner } from '../src/server.mjs';
import {
  installService,
  renderLaunchdPlist,
  renderSystemdUnit,
  renderWindowsStartupVbs,
  renderWindowsTaskArgs,
  serviceStatus,
  uninstallService,
} from '../src/service.mjs';
import { ProcessSupervisor, TunnelWatchdog } from '../src/supervisor.mjs';

const ONE_PIXEL_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
  'base64',
);

function buildMinimalPdf(text) {
  const stream = `BT /F1 12 Tf 72 720 Td (${text}) Tj ET`;
  const objects = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n',
    `4 0 obj << /Length ${Buffer.byteLength(stream)} >>\nstream\n${stream}\nendstream\nendobj\n`,
  ];
  let pdf = '%PDF-1.4\n';
  for (const obj of objects) pdf += obj;
  pdf += '%%EOF\n';
  return Buffer.from(pdf, 'latin1');
}

function encodeWsTextFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

function startMockCdpServer() {
  return new Promise((resolve) => {
    const tabs = [
      { id: 'tab1', type: 'page', title: 'Mock Page', url: 'https://example.test/start' },
    ];
    let lastNav = null;
    let lastClick = null;
    let lastType = null;
    let lastScreenshotParams = null;

    const server = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      const addr = server.address();
      if (u.pathname === '/json/version') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ Browser: 'MockChrome/1.0' }));
        return;
      }
      if (u.pathname === '/json/list') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(tabs.map((t) => ({
          ...t,
          webSocketDebuggerUrl: `ws://127.0.0.1:${addr.port}/devtools/page/${t.id}`,
        }))));
        return;
      }
      if (u.pathname === '/json/new' && req.method === 'PUT') {
        const targetUrl = decodeURIComponent(u.search.slice(1));
        const tab = { id: 'tab2', type: 'page', title: 'New Tab', url: targetUrl };
        tabs.push(tab);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(tab));
        return;
      }
      if (u.pathname.startsWith('/json/close/')) {
        const id = u.pathname.slice('/json/close/'.length);
        const idx = tabs.findIndex((t) => t.id === id);
        if (idx >= 0) tabs.splice(idx, 1);
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('Target is closing');
        return;
      }
      res.writeHead(404);
      res.end();
    });

    server.on('upgrade', (req, socket) => {
      const key = req.headers['sec-websocket-key'];
      const accept = crypto
        .createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest('base64');
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n'
        + 'Upgrade: websocket\r\n'
        + 'Connection: Upgrade\r\n'
        + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );

      let buf = Buffer.alloc(0);
      socket.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const opcode = buf[0] & 0x0f;
          const masked = (buf[1] & 0x80) !== 0;
          let len = buf[1] & 0x7f;
          let offset = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            offset = 4;
          }
          const maskLen = masked ? 4 : 0;
          if (buf.length < offset + maskLen + len) return;
          const mask = masked ? buf.subarray(offset, offset + 4) : null;
          const payload = Buffer.from(buf.subarray(offset + maskLen, offset + maskLen + len));
          if (masked && mask) {
            for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i % 4];
          }
          buf = buf.subarray(offset + maskLen + len);

          if (opcode === 0x08) {
            socket.end();
            return;
          }
          if (opcode !== 0x01) continue;
          const msg = JSON.parse(payload.toString('utf8'));
          let result = {};
          if (msg.method === 'Page.navigate') {
            lastNav = msg.params.url;
            tabs[0].url = msg.params.url;
            result = { frameId: 'f1' };
          } else if (msg.method === 'Page.captureScreenshot') {
            lastScreenshotParams = msg.params;
            result = { data: ONE_PIXEL_PNG.toString('base64') };
          } else if (msg.method === 'Runtime.evaluate') {
            const expr = msg.params.expression || '';
            if (expr.includes('innerText')) {
              result = { result: { value: { title: 'Mock Page', url: tabs[0].url, text: 'Hello from Mock CDP!' } } };
            } else if (expr.includes('.click()')) {
              lastClick = expr;
              result = { result: { value: { found: true, tag: 'BUTTON' } } };
            } else if (expr.includes('dispatchEvent')) {
              lastType = expr;
              result = { result: { value: { found: true, length: 5 } } };
            } else {
              result = { result: { value: 42 } };
            }
          }
          socket.write(encodeWsTextFrame(JSON.stringify({ id: msg.id, result })));
        }
      });
    });

    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        getState: () => ({ tabs, lastNav, lastClick, lastType, lastScreenshotParams }),
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function startMockBrowserMcpServer(serverName = 'browseros-neo', { screenshotFilePath = null, savedOutputOnly = false, useObjectActivePage = false } = {}) {
  let lastScreenshotArgs = null;
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      const msg = JSON.parse(text);
      if (msg.method === 'initialize') {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'mock-browser-sid' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: serverName, version: '1.0.0' } },
        }));
        return;
      }
      if (msg.method === 'tools/call') {
        const toolName = msg.params?.name;
        const toolArgs = msg.params?.arguments || {};
        res.writeHead(200, { 'Content-Type': 'application/json' });

        // Match real BrowserOS Neo contract: require integer `page` on page-scoped tools
        const requiresPage = ['navigate', 'screenshot', 'read', 'act', 'evaluate_in_page'].includes(toolName)
          || (toolName === 'tabs' && toolArgs.action === 'close');
        if (requiresPage && !Number.isInteger(toolArgs.page)) {
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            error: { code: -32602, message: 'missing field page' },
          }));
          return;
        }

        if (toolName === 'tabs' && toolArgs.action === 'active') {
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            result: useObjectActivePage
              ? {
                  structuredContent: { action: 'active', page: { pageId: 7, url: 'https://example.test/active' } },
                  content: [{ type: 'text', text: 'Active page: [7] https://example.test/active' }],
                }
              : {
                  structuredContent: { page: 7, url: 'https://example.test/active' },
                  content: [{ type: 'text', text: 'active page: 7 https://example.test/active' }],
                },
          }));
          return;
        }

        if (toolName === 'read_output') {
          if (!toolArgs.part) {
            res.end(JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                structuredContent: {
                  output: {
                    id: toolArgs.outputId,
                    parts: [{ name: 'screenshot.png', mimeType: 'image/png', bytes: ONE_PIXEL_PNG.length }],
                  },
                },
                content: [{ type: 'text', text: '{}' }],
              },
            }));
            return;
          }
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              structuredContent: { outputId: toolArgs.outputId, part: toolArgs.part, mimeType: 'image/png', bytes: ONE_PIXEL_PNG.length },
              content: [{ type: 'image', data: ONE_PIXEL_PNG.toString('base64'), mimeType: 'image/png' }],
            },
          }));
          return;
        }

        if (toolName === 'tabs' && toolArgs.action === 'list') {
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ mock_mcp: true, toolName, toolArgs, pages: [{ page: 7, url: 'https://example.test/active' }] }) }],
            },
          }));
          return;
        }

        if (toolName === 'screenshot') {
          lastScreenshotArgs = toolArgs;
          if (savedOutputOnly) {
            res.end(JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                structuredContent: {
                  output: {
                    id: 'out-123',
                    parts: [{ name: 'screenshot.png', mimeType: 'image/png', bytes: ONE_PIXEL_PNG.length }],
                  },
                },
                content: [{ type: 'text', text: '[Saved output: out-123. Use read_output with outputId and part; omit part to list parts.]' }],
              },
            }));
            return;
          }
          if (screenshotFilePath) {
            await fs.writeFile(screenshotFilePath, ONE_PIXEL_PNG);
            res.end(JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                content: [{ type: 'text', text: `Saved screenshot to ${screenshotFilePath}` }],
              },
            }));
            return;
          }
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            result: { content: [{ type: 'image', data: ONE_PIXEL_PNG.toString('base64'), mimeType: 'image/png' }] },
          }));
          return;
        }
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: { content: [{ type: 'text', text: JSON.stringify({ mock_mcp: true, toolName, toolArgs }) }] },
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}/mcp`,
        getLastScreenshotArgs: () => lastScreenshotArgs,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

describe('v2 features', () => {
  let tmpDir;
  let rootA;
  let outsideDir;
  let mockCdp;
  let mockMcp;
  let hub;
  let hubToken;
  let clipValue = 'initial';

  async function mcpCall(serverObj, token, name, args = {}) {
    const res = await fetch(`http://127.0.0.1:${serverObj.mcpPort}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: Math.floor(Math.random() * 1e6),
        method: 'tools/call',
        params: { name, arguments: args },
      }),
    });
    assert.equal(res.status, 200);
    return (await res.json()).result;
  }

  before(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gem-local-v2-'));
    rootA = path.join(tmpDir, 'rootA');
    outsideDir = path.join(tmpDir, 'outside');
    await fs.mkdir(path.join(rootA, 'sub'), { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });

    await fs.writeFile(path.join(rootA, 'alpha.txt'), 'hello alpha\nneedle-123\n', 'utf8');
    await fs.writeFile(path.join(rootA, 'sub', 'beta.mjs'), 'export const val = "NEEDLE-456";\n', 'utf8');
    await fs.writeFile(path.join(rootA, 'tiny.png'), ONE_PIXEL_PNG);
    await fs.writeFile(path.join(rootA, 'sample.pdf'), buildMinimalPdf('Hello PDF World'));
    await fs.writeFile(path.join(outsideDir, 'secret.txt'), 'needle-secret\n', 'utf8');
    await fs.symlink(path.join(outsideDir, 'secret.txt'), path.join(rootA, 'escape.txt'));

    mockCdp = await startMockCdpServer();
    mockMcp = await startMockBrowserMcpServer();

    const hubCfgPath = path.join(tmpDir, 'hub-config.json');
    await fs.writeFile(hubCfgPath, JSON.stringify({
      public_url: 'https://hub.example.test',
      mcp_port: 0,
      admin_port: 0,
      approval_enabled: false,
      allowed_roots: [{ path: rootA, mode: 'rw' }],
      browser: {
        default_profile: 'mock-cdp',
        profiles: {
          'mock-cdp': { protocol: 'cdp', cdp_url: mockCdp.url },
          'mock-mcp': { protocol: 'mcp', mcp_url: mockMcp.url },
        },
      },
    }), 'utf8');

    hub = await createGemLocalServer({
      configPath: hubCfgPath,
      dataDir: path.join(tmpDir, 'hub-data'),
      cronTickIntervalMs: 0,
      clipboardBackend: {
        name: 'mock',
        read: async () => clipValue,
        write: async (t) => { clipValue = t; },
      },
    });

    const { client } = await hub.oauthStore.registerClient({
      client_name: 'v2 test',
      redirect_uris: ['https://vertexaisearch.cloud.google.com/oauth-redirect'],
      token_endpoint_auth_method: 'none',
      dynamic: false,
    });
    const pair = await hub.oauthStore.issueTokenPair({
      client_id: client.client_id,
      scope: 'mcp',
      resource: 'https://hub.example.test/mcp',
      config: hub.config,
    });
    hubToken = pair.access_token;
  });

  after(async () => {
    await hub.close();
    await mockCdp.close();
    await mockMcp.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it('1. generates cross-platform autostart service files (systemd, launchd, Windows)', async () => {
    const unit = renderSystemdUnit({ rootDir: '/opt/gem-local', configPath: '/opt/gem-local/config.json' });
    assert.match(unit, /supervise --config \/opt\/gem-local\/config\.json/);
    assert.equal(unit.includes('--machine'), false);
    assert.match(unit, /Restart=always/);
    assert.match(unit, /UnsetEnvironment=/);

    const plist = renderLaunchdPlist({ rootDir: '/opt/gem-local', configPath: '/opt/gem-local/config.json', dataDir: '/opt/gem-local/data' });
    assert.match(plist, /<key>KeepAlive<\/key>/);
    assert.match(plist, /com\.gem-local/);

    const vbs = renderWindowsStartupVbs({ rootDir: 'C:\\gem-local', configPath: 'C:\\gem-local\\config.json' });
    assert.match(vbs, /WScript\.Shell/);
    assert.match(vbs, /supervise/);

    const winArgs = renderWindowsTaskArgs({ rootDir: 'C:\\gem-local', configPath: 'C:\\gem-local\\config.json' });
    assert.ok(winArgs.includes('/SC') && winArgs.includes('ONLOGON'));

    const svcOut = path.join(tmpDir, 'svc');
    const inst = await installService({
      platform: 'linux',
      rootDir: tmpDir,
      configPath: path.join(tmpDir, 'hub-config.json'),
      outputDir: svcOut,
      activate: false,
    });
    assert.equal(inst.ok, true);
    const st = await serviceStatus({ platform: 'linux', outputDir: svcOut });
    assert.equal(st.installed, true);
    const uninst = await uninstallService({ platform: 'linux', outputDir: svcOut, activate: false });
    assert.equal(uninst.removed, true);
  });

  it('2. supervisor restarts crashed child with backoff and tunnel watchdog recovers disconnected Funnel', async () => {
    const spawned = [];
    const fakeSpawn = () => {
      const ee = new EventEmitter();
      ee.pid = 1000 + spawned.length;
      ee.exitCode = null;
      ee.kill = () => {
        ee.exitCode = 0;
        ee.emit('exit', 0, 'SIGTERM');
      };
      spawned.push(ee);
      return ee;
    };

    const sup = new ProcessSupervisor({
      args: ['dummy'],
      cwd: tmpDir,
      config: {
        ...hub.config,
        supervisor: { restart_delay_ms: 50, max_restart_delay_ms: 200, stable_reset_ms: 5000, health_interval_ms: 60_000, health_failure_threshold: 2 },
      },
      logger: () => {},
      spawnFn: fakeSpawn,
      probeLocalFn: async () => false,
    });
    sup.start();
    assert.equal(spawned.length, 1);

    // Crash triggers automatic restart
    spawned[0].emit('exit', 1, null);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(spawned.length, 2);

    // Two consecutive local health failures trigger restart
    await sup.checkHealth();
    await sup.checkHealth();
    await new Promise((r) => setTimeout(r, 140));
    assert.equal(spawned.length, 3);
    await sup.stop();

    let recovered = 0;
    const wd = new TunnelWatchdog({
      config: {
        ...hub.config,
        tunnel: { enabled: true, type: 'tailscale_funnel', https_port: 10000, health_url: '', check_interval_ms: 60_000, failure_threshold: 2, recover_command: '' },
      },
      audit: hub.audit,
      logger: () => {},
      probeLocalFn: async () => true,
      probeTunnelFn: async () => false,
      recoverFn: async () => {
        recovered += 1;
        return 'mock-recovered';
      },
    });
    await wd.checkOnce();
    assert.equal(recovered, 0);
    await wd.checkOnce();
    assert.equal(recovered, 1);
  });

  it('3. search supports glob and grep strictly inside allowed_roots and skips escaping symlinks', async () => {
    const g = await mcpCall(hub, hubToken, 'search', { mode: 'glob', pattern: '**/*.mjs', path: rootA });
    const gData = JSON.parse(g.content[0].text);
    assert.equal(gData.count, 1);
    assert.match(gData.matches[0].path, /beta\.mjs$/);

    const gr = await mcpCall(hub, hubToken, 'search', { mode: 'grep', pattern: 'needle-', path: rootA });
    const grData = JSON.parse(gr.content[0].text);
    assert.equal(grData.count, 2);
    assert.equal(grData.matches.some((m) => m.path.includes('escape.txt')), false, 'must skip symlink escaping allowed_roots');

    const grRegex = await mcpCall(hub, hubToken, 'search', { mode: 'grep', pattern: 'NEEDLE-\\d+', regex: true, case_sensitive: true, glob: '*.mjs', path: rootA });
    assert.equal(JSON.parse(grRegex.content[0].text).count, 1);

    const bad = await mcpCall(hub, hubToken, 'search', { mode: 'grep', pattern: 'needle', path: outsideDir });
    assert.equal(bad.isError, true);
  });

  it('4. read returns base64 image block for PNG and extracted text for PDF (pdftotext + pure-JS fallback)', async () => {
    const imgRes = await mcpCall(hub, hubToken, 'read', { path: path.join(rootA, 'tiny.png') });
    assert.equal(imgRes.content[0].type, 'image');
    assert.equal(imgRes.content[0].mimeType, 'image/png');
    assert.equal(imgRes.content[0].data, ONE_PIXEL_PNG.toString('base64'));

    const pdfRes = await mcpCall(hub, hubToken, 'read', { path: path.join(rootA, 'sample.pdf') });
    const pdfData = JSON.parse(pdfRes.content[0].text);
    assert.equal(pdfData.type, 'pdf');
    assert.match(pdfData.content, /Hello PDF World/);

    // Directly test pure-JS fallback
    const pureText = extractPdfTextPureJs(buildMinimalPdf('Pure JS Fallback Text'));
    assert.match(pureText, /Pure JS Fallback Text/);
  });

  it('5. process lists processes/ports, kills current-user child, and refuses foreign UID / self / PID 1', async () => {
    const listRes = await mcpCall(hub, hubToken, 'process', { action: 'list', filter: String(process.pid), limit: 10 });
    const listData = JSON.parse(listRes.content[0].text);
    assert.ok(listData.processes.some((p) => p.pid === process.pid));

    const portsRes = await mcpCall(hub, hubToken, 'process', { action: 'ports', port: hub.mcpPort });
    const portsData = JSON.parse(portsRes.content[0].text);
    assert.ok(portsData.ports.some((p) => p.port === hub.mcpPort));

    await assert.rejects(() => killUserProcess({ pid: 1 }), /system PID/i);
    await assert.rejects(() => killUserProcess({ pid: process.pid }), /gem-local itself/i);
    await assert.rejects(
      () => killUserProcess({ pid: 999999, ownerLookupFn: async () => ({ uid: 0, user: 'root' }) }),
      /another user|owned by uid=0/i,
    );

    const sleeper = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
    const killRes = await mcpCall(hub, hubToken, 'process', { action: 'kill', pid: sleeper.pid, signal: 'SIGTERM' });
    assert.equal(JSON.parse(killRes.content[0].text).ok, true);
  });

  it('6. clipboard reads/writes via backend and audits operations', async () => {
    const w = await mcpCall(hub, hubToken, 'clipboard', { action: 'write', text: 'copied-by-gem-local' });
    assert.equal(JSON.parse(w.content[0].text).ok, true);
    const r = await mcpCall(hub, hubToken, 'clipboard', { action: 'read' });
    assert.equal(JSON.parse(r.content[0].text).text, 'copied-by-gem-local');
  });

  it('7. cron persists jobs, blocks dangerous commands, restores on restart, executes on tick, and removes', async () => {
    const denied = await mcpCall(hub, hubToken, 'cron', { action: 'add', schedule: '@every 60s', command: 'rm -rf /', cwd: rootA });
    assert.equal(denied.isError, true);
    assert.match(denied.content[0].text, /safety policy/i);

    const addedRes = await mcpCall(hub, hubToken, 'cron', {
      action: 'add',
      name: 'echo-job',
      schedule: '@every 60s',
      command: process.platform === 'win32' ? 'Write-Output cron-ok' : 'echo cron-ok',
      cwd: rootA,
    });
    const added = JSON.parse(addedRes.content[0].text).job;
    assert.ok(added.id);

    // Reload scheduler from disk to verify persistence across restart
    await hub.cronScheduler.init();
    const list = hub.cronScheduler.listJobs();
    assert.equal(list.length, 1);
    assert.equal(list[0].id, added.id);

    const ran = await hub.cronScheduler.tick(Date.now() + 61_000);
    assert.equal(ran.length, 1);
    assert.equal(ran[0].last_exit_code, 0);
    assert.match(ran[0].last_stdout_tail, /cron-ok/);

    const rem = await mcpCall(hub, hubToken, 'cron', { action: 'remove', id: added.id });
    assert.equal(JSON.parse(rem.content[0].text).ok, true);
    assert.equal(hub.cronScheduler.listJobs().length, 0);
  });

  it('8. browser controls both CDP (tabs/open/screenshot/text/click/type/eval/close) and MCP HTTP backends', async () => {
    // CDP backend
    const st = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'status', profile: 'mock-cdp' })).content[0].text);
    assert.equal(st.cdp_reachable, true);
    assert.equal(st.tab_count, 1);

    const blocked = await mcpCall(hub, hubToken, 'browser', { action: 'open', profile: 'mock-cdp', url: 'file:///etc/passwd' });
    assert.equal(blocked.isError, true);
    assert.match(blocked.content[0].text, /blocked URL scheme/i);

    const opened = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'open', profile: 'mock-cdp', url: 'https://example.test/hello' })).content[0].text);
    assert.equal(opened.ok, true);

    const ss = await mcpCall(hub, hubToken, 'browser', { action: 'screenshot', profile: 'mock-cdp' });
    assert.equal(ss.isError, false);
    assert.deepEqual(Object.keys(ss.content[0]).sort(), ['data', 'mimeType', 'type']);
    assert.equal(ss.content[0].type, 'image');
    assert.equal(ss.content[0].mimeType, 'image/jpeg');
    assert.equal(ss.content[0].data, ONE_PIXEL_PNG.toString('base64'));
    assert.deepEqual(mockCdp.getState().lastScreenshotParams, {
      format: 'jpeg',
      quality: 60,
      captureBeyondViewport: false,
    });

    const ssPng = await mcpCall(hub, hubToken, 'browser', { action: 'screenshot', profile: 'mock-cdp', format: 'png' });
    assert.equal(ssPng.isError, false);
    assert.equal(ssPng.content[0].mimeType, 'image/png');
    assert.equal(mockCdp.getState().lastScreenshotParams.format, 'png');
    assert.equal(mockCdp.getState().lastScreenshotParams.quality, undefined);

    const txt = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'text', profile: 'mock-cdp' })).content[0].text);
    assert.match(txt.text, /Hello from Mock CDP/);

    const clk = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'click', profile: 'mock-cdp', selector: '#go' })).content[0].text);
    assert.equal(clk.ok, true);

    const typ = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'type', profile: 'mock-cdp', selector: '#q', text: 'hello' })).content[0].text);
    assert.equal(typ.ok, true);

    const ev = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'eval', profile: 'mock-cdp', expression: '21 * 2' })).content[0].text);
    assert.equal(ev.value, 42);

    const newTab = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'open', profile: 'mock-cdp', url: 'https://example.test/two', new_tab: true })).content[0].text);
    const closed = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'close', profile: 'mock-cdp', target_id: newTab.id })).content[0].text);
    assert.equal(closed.ok, true);

    // MCP HTTP backend (BrowserOS Neo style: requires integer `page` on navigate/screenshot/read/act/eval/close)
    const mcpTabs = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'tabs', profile: 'mock-mcp' })).content[0].text);
    assert.equal(mcpTabs.mock_mcp, true);
    assert.equal(mcpTabs.toolName, 'tabs');

    const mcpOpen = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'open', profile: 'mock-mcp', url: 'https://example.test/nav' })).content[0].text);
    assert.equal(mcpOpen.toolName, 'navigate');
    assert.equal(mcpOpen.toolArgs.page, 7);
    assert.equal(mcpOpen.toolArgs.action, 'url');
    assert.equal(mcpOpen.toolArgs.url, 'https://example.test/nav');

    const mcpText = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'text', profile: 'mock-mcp' })).content[0].text);
    assert.equal(mcpText.toolName, 'read');
    assert.equal(mcpText.toolArgs.page, 7);

    const mcpClick = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'click', profile: 'mock-mcp', selector: 'e12' })).content[0].text);
    assert.equal(mcpClick.toolName, 'act');
    assert.equal(mcpClick.toolArgs.page, 7);
    assert.equal(mcpClick.toolArgs.kind, 'click');
    assert.equal(mcpClick.toolArgs.ref, 'e12');

    const mcpType = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'type', profile: 'mock-mcp', selector: 'e15', text: 'abc' })).content[0].text);
    assert.equal(mcpType.toolName, 'act');
    assert.equal(mcpType.toolArgs.page, 7);
    assert.equal(mcpType.toolArgs.kind, 'fill');
    assert.equal(mcpType.toolArgs.value, 'abc');

    const mcpEval = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'eval', profile: 'mock-mcp', expression: 'return 1+1' })).content[0].text);
    assert.equal(mcpEval.toolName, 'evaluate_in_page');
    assert.equal(mcpEval.toolArgs.page, 7);
    assert.equal(mcpEval.toolArgs.code, 'return 1+1');

    const mcpClose = JSON.parse((await mcpCall(hub, hubToken, 'browser', { action: 'close', profile: 'mock-mcp' })).content[0].text);
    assert.equal(mcpClose.toolName, 'tabs');
    assert.equal(mcpClose.toolArgs.action, 'close');
    assert.equal(mcpClose.toolArgs.page, 7);

    const mcpSs = await mcpCall(hub, hubToken, 'browser', { action: 'screenshot', profile: 'mock-mcp' });
    assert.equal(mcpSs.isError, false);
    assert.deepEqual(Object.keys(mcpSs.content[0]).sort(), ['data', 'mimeType', 'type']);
    assert.equal(mcpSs.content[0].type, 'image');
    assert.equal(mcpSs.content[0].data.startsWith('data:'), false);
    assert.deepEqual(mockMcp.getLastScreenshotArgs(), {
      page: 7,
      format: 'jpeg',
      quality: 60,
      size: { width: 1280 },
    });

    // Passthrough mcp_tool="screenshot" auto-resolves page and applies default compression
    const mcpRawSs = await mcpCall(hub, hubToken, 'browser', { action: 'screenshot', profile: 'mock-mcp', mcp_tool: 'screenshot' });
    assert.equal(mcpRawSs.isError, false);
    assert.equal(mcpRawSs.content[0].type, 'image');
    assert.deepEqual(mockMcp.getLastScreenshotArgs(), {
      page: 7,
      format: 'jpeg',
      quality: 60,
      size: { width: 1280 },
    });

    // Explicit overrides for format/quality/max_width
    await mcpCall(hub, hubToken, 'browser', { action: 'screenshot', profile: 'mock-mcp', format: 'jpeg', quality: 45, max_width: 960 });
    assert.deepEqual(mockMcp.getLastScreenshotArgs(), {
      page: 7,
      format: 'jpeg',
      quality: 45,
      size: { width: 960 },
    });
    await mcpCall(hub, hubToken, 'browser', { action: 'screenshot', profile: 'mock-mcp', format: 'png', full_page: true });
    assert.deepEqual(mockMcp.getLastScreenshotArgs(), {
      page: 7,
      format: 'png',
      fullPage: true,
    });

    // Disk-saved screenshot reference must be read and returned as MCP inline image block
    const shotPath = path.join(tmpDir, 'browseros-shot.png');
    const diskShotSrv = await startMockBrowserMcpServer('browseros-neo', { screenshotFilePath: shotPath });
    try {
      const diskSs = await mcpCall(hub, hubToken, 'browser', {
        action: 'screenshot',
        profile: 'mock-mcp',
        protocol: 'mcp',
        mcp_url: diskShotSrv.url,
      });
      assert.equal(diskSs.content[0].type, 'image');
      assert.equal(diskSs.content[0].mimeType, 'image/png');
      assert.equal(diskSs.content[0].data, ONE_PIXEL_PNG.toString('base64'));
      assert.ok(diskSs.content.some((c) => c.type === 'text' && c.text.includes(shotPath)));
    } finally {
      await diskShotSrv.close();
    }

    // Saved output reference (no inline image) must be fetched via upstream read_output and returned clean
    const savedOutSrv = await startMockBrowserMcpServer('browseros-neo', { savedOutputOnly: true, useObjectActivePage: true });
    try {
      const savedSs = await mcpCall(hub, hubToken, 'browser', {
        action: 'screenshot',
        profile: 'mock-mcp',
        protocol: 'mcp',
        mcp_url: savedOutSrv.url,
      });
      assert.equal(savedSs.isError, false);
      assert.deepEqual(Object.keys(savedSs.content[0]).sort(), ['data', 'mimeType', 'type']);
      assert.equal(savedSs.content[0].type, 'image');
      assert.equal(savedSs.content[0].mimeType, 'image/png');
      assert.equal(savedSs.content[0].data, ONE_PIXEL_PNG.toString('base64'));
      assert.equal(savedSs.structuredContent, undefined);
      assert.equal(savedSs.content.some((c) => c.type === 'text' && c.text.includes('Use read_output')), false);
    } finally {
      await savedOutSrv.close();
    }
  });

  it('9. browser auto-discovers ports purely via local port scan + handshake, caches, respects explicit url, and re-probes on restart', async () => {
    const srv1 = await startMockBrowserMcpServer('browseros-neo');
    let srv2 = null;
    try {
      const port1 = Number(new URL(srv1.url).port);
      let activePorts = [
        { proto: 'tcp', local_address: `127.0.0.1:${hub.mcpPort}`, port: hub.mcpPort, state: 'LISTEN', process: 'node' },
        { proto: 'tcp', local_address: `127.0.0.1:${port1}`, port: port1, state: 'LISTEN', process: 'browseros' },
      ];
      let listCalls = 0;
      const ctrl = new BrowserController(
        {
          mcp_port: hub.mcpPort,
          admin_port: hub.adminPort,
          browser: {
            default_profile: 'browseros-neo',
            profiles: {
              'browseros-neo': { protocol: 'auto', mcp_url: '', cdp_url: '' },
              'ego-lite': { protocol: 'auto', mcp_url: '', cdp_url: '' },
            },
          },
        },
        {
          listPortsFn: async () => {
            listCalls += 1;
            return { ports: activePorts };
          },
          probeTimeoutMs: 500,
        },
      );

      // 1. Explicit mcp_url bypasses port scan completely
      const exp = await ctrl.execute({ action: 'status', profile: 'browseros-neo', mcp_url: srv1.url });
      assert.equal(exp.data.source, 'explicit');
      assert.equal(exp.data.mcp_url, srv1.url);
      assert.equal(exp.data.mcp_reachable, true);
      assert.equal(listCalls, 0);

      // 2. Empty mcp_url scans local listening ports, skips gem-local, discovers srv1, and caches
      const st1 = await ctrl.execute({ action: 'status', profile: 'browseros-neo' });
      assert.equal(st1.data.source, 'port-scan');
      assert.equal(st1.data.mcp_url, srv1.url);
      assert.equal(st1.data.mcp_reachable, true);
      assert.equal(listCalls, 1);

      // 3. Subsequent action reuses cached endpoint (no extra scan)
      const t1 = await ctrl.execute({ action: 'tabs', profile: 'browseros-neo' });
      assert.equal(t1.kind, 'mcp_raw');
      assert.equal(listCalls, 1);

      // 4. Simulate BrowserOS Neo restart on a brand new port
      await srv1.close();
      srv2 = await startMockBrowserMcpServer('browseros-neo');
      const port2 = Number(new URL(srv2.url).port);
      activePorts = [
        { proto: 'tcp', local_address: `127.0.0.1:${hub.mcpPort}`, port: hub.mcpPort, state: 'LISTEN', process: 'node' },
        { proto: 'tcp', local_address: `127.0.0.1:${port2}`, port: port2, state: 'LISTEN', process: 'browseros' },
      ];

      // Next call detects dead cache, clears it, re-scans, discovers port2, and succeeds
      const t2 = await ctrl.execute({ action: 'tabs', profile: 'browseros-neo' });
      assert.equal(t2.kind, 'mcp_raw');
      assert.equal(listCalls, 2);
      assert.equal(ctrl._cache.get('browseros-neo').mcp_url, srv2.url);

      // 5. ego-lite with empty config auto-discovers mock CDP server via /json/version port scan
      const cdpPort = Number(new URL(mockCdp.url).port);
      activePorts = [{ proto: 'tcp', local_address: `127.0.0.1:${cdpPort}`, port: cdpPort, state: 'LISTEN', process: 'ego-browser' }];
      const egoSt = await ctrl.execute({ action: 'status', profile: 'ego-lite' });
      assert.equal(egoSt.data.source, 'port-scan');
      assert.equal(egoSt.data.backend, 'cdp');
      assert.equal(egoSt.data.cdp_url, mockCdp.url);
    } finally {
      await srv1.close().catch(() => {});
      if (srv2) await srv2.close().catch(() => {});
    }
  });

  it('10. auto-avoids occupied mcp_port/admin_port, honors strict_ports, warns on unset public_url, defaults tunnel=none, and formats missing-tool hints', async () => {
    // 1. Occupy two ports with dummy servers
    const occupy = () => new Promise((resolve) => {
      const s = http.createServer((_req, res) => res.end('busy'));
      s.listen(0, '127.0.0.1', () => resolve({ server: s, port: s.address().port }));
    });
    const occ1 = await occupy();
    const occ2 = await occupy();
    let fallbackSrv = null;
    try {
      const cfgPath = path.join(tmpDir, 'fallback-config.json');
      await fs.writeFile(cfgPath, JSON.stringify({
        public_url: '',
        mcp_port: occ1.port,
        admin_port: occ2.port,
        strict_ports: false,
        allowed_roots: [{ path: rootA, mode: 'ro' }],
      }), 'utf8');

      fallbackSrv = await createGemLocalServer({
        configPath: cfgPath,
        dataDir: path.join(tmpDir, 'fallback-data'),
        cronTickIntervalMs: 0,
      });

      assert.equal(fallbackSrv.mcpPortFallback, true);
      assert.equal(fallbackSrv.adminPortFallback, true);
      assert.notEqual(fallbackSrv.mcpPort, occ1.port);
      assert.notEqual(fallbackSrv.adminPort, occ2.port);
      assert.ok(fallbackSrv.browser._getExcludePorts().includes(fallbackSrv.mcpPort));
      assert.ok(fallbackSrv.browser._getExcludePorts().includes(fallbackSrv.adminPort));

      // public_url empty/placeholder/localhost warns in banner
      assert.equal(isPublicUrlConfigured(''), false);
      assert.equal(isPublicUrlConfigured('http://127.0.0.1:8787'), false);
      assert.equal(isPublicUrlConfigured('https://your-tunnel-domain.example.com'), false);
      assert.equal(isPublicUrlConfigured('https://my-host.ts.net:10000'), true);
      const banner = formatStartupBanner(fallbackSrv, { code: 'TEST-1234' });
      assert.match(banner, /WARNING: public_url is not configured/);
      assert.match(banner, /auto-selected/);
      assert.match(banner, /Tunnel Mode:\s+none/);

      // Tunnel defaults to disabled & type="none" (never hardcoded)
      assert.equal(fallbackSrv.config.tunnel.type, 'none');
      assert.equal(fallbackSrv.config.tunnel.enabled, false);
      assert.equal(fallbackSrv.config.tunnel.https_port, null);

      const noneWd = new TunnelWatchdog({ config: fallbackSrv.config, logger: () => {} });
      const wdRes = await noneWd.checkOnce();
      assert.equal(wdRes.skipped, true);

      // strict_ports: true fails fast on EADDRINUSE
      const strictCfgPath = path.join(tmpDir, 'strict-config.json');
      await fs.writeFile(strictCfgPath, JSON.stringify({
        public_url: 'https://real-tunnel.ts.net',
        mcp_port: occ1.port,
        admin_port: 0,
        strict_ports: true,
        allowed_roots: [],
      }), 'utf8');
      await assert.rejects(
        () => createGemLocalServer({ configPath: strictCfgPath, dataDir: path.join(tmpDir, 'strict-data'), cronTickIntervalMs: 0 }),
        (err) => err.code === 'EADDRINUSE',
      );

      // Missing-tool hints are clear & platform-specific
      assert.match(formatMissingToolHint('clipboard', 'linux'), /apt install xclip/);
      assert.match(formatMissingToolHint('clipboard', 'darwin'), /pbcopy/);
      assert.match(formatMissingToolHint('clipboard', 'win32'), /powershell\.exe/);
      assert.match(formatMissingToolHint('pdftotext', 'linux'), /poppler-utils/);
      assert.match(formatMissingToolHint('pdftotext', 'darwin'), /brew install poppler/);
      assert.match(formatMissingToolHint('pdftotext', 'win32'), /Poppler/);

      // Clipboard ENOENT returns friendly hint instead of raw error
      const clipEnoent = createClipboardManager({
        backendOverride: {
          name: 'missing-mock',
          read: async () => { const e = new Error('spawn ENOENT'); e.code = 'ENOENT'; throw e; },
          write: async () => { const e = new Error('spawn ENOENT'); e.code = 'ENOENT'; throw e; },
        },
      });
      await assert.rejects(() => clipEnoent.read(), /clipboard|xclip|pbcopy|powershell/i);

      // PDF pure-JS fallback attaches pdftotext install hint
      const pdfStat = await fs.stat(path.join(rootA, 'sample.pdf'));
      const pdfOut = await extractPdfText(path.join(rootA, 'sample.pdf'), pdfStat, { forcePureJs: true });
      assert.equal(pdfOut.extractor, 'pure-js');
      assert.match(pdfOut.hint || '', /poppler/i);
    } finally {
      if (fallbackSrv) await fallbackSrv.close();
      await new Promise((r) => occ1.server.close(() => r()));
      await new Promise((r) => occ2.server.close(() => r()));
    }
  });
});
