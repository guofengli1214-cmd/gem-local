import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { isSelfProtected, realpathSafe } from '../security/path-guard.mjs';
import { detectMediaType, readImageFile } from './media.mjs';
import { listPorts } from './process-mgr.mjs';

const DEFAULT_PROXY_PORTS = new Set([7890, 7897, 1080, 10808]);
const SCAN_CANDIDATE_CAP = 40;
const SCAN_CONCURRENCY = 8;
const DEFAULT_SCREENSHOT_FORMAT = 'jpeg';
const DEFAULT_SCREENSHOT_QUALITY = 60;
const DEFAULT_SCREENSHOT_MAX_WIDTH = 1280;

function clampInt(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function buildMcpScreenshotArgs(args = {}, page = null) {
  const format = args.format === 'png' ? 'png' : (args.format === 'jpeg' ? 'jpeg' : DEFAULT_SCREENSHOT_FORMAT);
  const fullPage = args.full_page !== undefined ? Boolean(args.full_page) : undefined;
  const maxWidth = clampInt(args.max_width, 320, 4096, DEFAULT_SCREENSHOT_MAX_WIDTH);
  const out = {
    ...(page !== null && page !== undefined ? { page } : {}),
    format,
    ...(format !== 'png' ? { quality: clampInt(args.quality, 10, 100, DEFAULT_SCREENSHOT_QUALITY) } : {}),
    ...(fullPage !== undefined ? { fullPage } : {}),
    ...(!fullPage ? { size: { width: maxWidth } } : {}),
  };
  return out;
}

const PROFILE_ALIASES = {
  'browseros-neo': ['browseros-neo', 'browseros', 'browserosneo', 'neo'],
  'ego-lite': ['ego-lite', 'egolite', 'ego-browser', 'egobrowser', 'ego'],
};

function normalizeKey(str) {
  return String(str || '').toLowerCase().replace(/[-_\s]/g, '');
}

function getProfileHints(profileName) {
  const key = String(profileName || '').toLowerCase();
  const base = PROFILE_ALIASES[key] || [key];
  return base.map(normalizeKey).filter(Boolean);
}

function matchesHints(text, hints) {
  const norm = normalizeKey(text);
  if (!norm) return false;
  return hints.some((h) => h && norm.includes(h));
}

function assertHttpUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error('url must be a non-empty string');
  }
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error(`invalid URL: ${rawUrl}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`blocked URL scheme "${u.protocol}" (only http:// and https:// are allowed)`);
  }
  return u.toString();
}

async function fetchJson(url, options = {}, timeoutMs = 5000) {
  const res = await fetch(url, { ...options, signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} from ${url}`);
  }
  return res.json();
}

async function parseJsonOrSse(res, expectedId = null) {
  const ct = String(res.headers.get('content-type') || '');
  if (ct.includes('text/event-stream')) {
    const raw = await res.text();
    let fallback = null;
    for (const line of raw.split(/\r?\n/)) {
      if (!line.startsWith('data:')) continue;
      const dataStr = line.slice(5).trim();
      if (!dataStr.startsWith('{')) continue;
      try {
        const parsed = JSON.parse(dataStr);
        if (expectedId !== null && parsed.id === expectedId) {
          return parsed;
        }
        if (parsed.result !== undefined || parsed.error !== undefined) {
          fallback = parsed;
        }
      } catch {
        // skip incomplete or non-JSON SSE lines
      }
    }
    if (fallback) return fallback;
    throw new Error('invalid SSE response from Browser MCP');
  }
  return res.json();
}

/**
 * Probes an HTTP endpoint with an MCP `initialize` handshake.
 * Rejects gem-local itself so port scanning never loops back.
 */
export async function probeMcpEndpoint(url, timeoutMs = 800) {
  if (!url) return { ok: false };
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'gem-local', version: '1.0.0' },
        },
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return { ok: false };
    const body = await parseJsonOrSse(res);
    if (!body || typeof body !== 'object' || !body.result || typeof body.result !== 'object') {
      return { ok: false };
    }
    const serverName = String(body.result.serverInfo?.name || '');
    if (serverName.toLowerCase() === 'gem-local') {
      return { ok: false };
    }
    return {
      ok: true,
      url,
      serverName,
      sessionId: res.headers.get('mcp-session-id') || null,
    };
  } catch {
    return { ok: false };
  }
}

/**
 * Probes a CDP HTTP endpoint via `/json/version`.
 */
export async function probeCdpEndpoint(url, timeoutMs = 800) {
  if (!url) return { ok: false };
  const base = url.replace(/\/+$/, '');
  try {
    const data = await fetchJson(`${base}/json/version`, {}, timeoutMs);
    if (!data || (!data.webSocketDebuggerUrl && !data.Browser)) {
      return { ok: false };
    }
    return {
      ok: true,
      url: base,
      browser: String(data.Browser || ''),
    };
  } catch {
    return { ok: false };
  }
}

function isLocalListenEntry(entry) {
  if (!entry || !Number.isInteger(entry.port)) return false;
  const proto = String(entry.proto || '').toLowerCase();
  if (proto && !proto.startsWith('tcp')) return false;
  const state = String(entry.state || '').toUpperCase();
  if (state && !state.includes('LISTEN') && state !== 'UNCONN') return false;
  const addr = String(entry.local_address || '');
  return (
    addr.startsWith('127.0.0.1:')
    || addr.startsWith('[::1]:')
    || addr.startsWith('::1:')
    || addr.startsWith('0.0.0.0:')
    || addr.startsWith('[::]:')
    || addr.startsWith(':::')
    || addr.startsWith('*:')
    || addr.startsWith('localhost:')
  );
}

/**
 * Scans local listening TCP ports and probes candidates via MCP `initialize` and/or CDP `/json/version`.
 */
export async function discoverByPortScan({
  profileName,
  protocol = 'auto',
  excludePorts = [],
  listPortsFn = () => listPorts({ limit: 300 }),
  probeTimeoutMs = 800,
}) {
  const excluded = new Set([...DEFAULT_PROXY_PORTS, ...excludePorts.filter((p) => Number.isInteger(p) && p > 0)]);
  const hints = getProfileHints(profileName);

  let portList = [];
  try {
    const res = await listPortsFn();
    portList = Array.isArray(res?.ports) ? res.ports : [];
  } catch {
    return null;
  }

  // Deduplicate by port, preferring entries with process names
  const byPort = new Map();
  for (const entry of portList) {
    if (!isLocalListenEntry(entry)) continue;
    const p = entry.port;
    if (p < 1024 || p > 65535 || excluded.has(p)) continue;
    const existing = byPort.get(p);
    if (!existing || (!existing.process && entry.process)) {
      byPort.set(p, { port: p, process: String(entry.process || '') });
    }
  }

  const score = (item) => {
    const proc = item.process.toLowerCase();
    if (matchesHints(proc, hints)) return 0;
    if (/chrome|chromium|electron|browser/.test(proc)) return 1;
    if (item.port >= 9000 && item.port <= 9999) return 2;
    return 3;
  };

  const candidates = [...byPort.values()]
    .sort((a, b) => score(a) - score(b) || a.port - b.port)
    .slice(0, SCAN_CANDIDATE_CAP);

  if (candidates.length === 0) return null;

  async function probeBatch(fn) {
    const hits = [];
    for (let i = 0; i < candidates.length; i += SCAN_CONCURRENCY) {
      const batch = candidates.slice(i, i + SCAN_CONCURRENCY);
      const results = await Promise.all(batch.map(fn));
      for (const r of results) {
        if (r && r.ok) hits.push(r);
      }
      // Early return if we already found an exact profile-hint match
      const exact = hits.find((h) => h.hintMatch);
      if (exact) return exact;
    }
    return hits[0] || null;
  }

  if (protocol === 'auto' || protocol === 'mcp') {
    const mcpHit = await probeBatch(async (c) => {
      const url = `http://127.0.0.1:${c.port}/mcp`;
      const probe = await probeMcpEndpoint(url, probeTimeoutMs);
      if (!probe.ok) return null;
      return {
        ...probe,
        backend: 'mcp',
        mcp_url: url,
        cdp_url: '',
        process: c.process,
        hintMatch: matchesHints(probe.serverName, hints) || matchesHints(c.process, hints),
      };
    });
    if (mcpHit) return mcpHit;
  }

  if (protocol === 'auto' || protocol === 'cdp') {
    const cdpHit = await probeBatch(async (c) => {
      const url = `http://127.0.0.1:${c.port}`;
      const probe = await probeCdpEndpoint(url, probeTimeoutMs);
      if (!probe.ok) return null;
      return {
        ...probe,
        backend: 'cdp',
        mcp_url: '',
        cdp_url: url,
        serverName: probe.browser || '',
        process: c.process,
        hintMatch: matchesHints(probe.browser, hints) || matchesHints(c.process, hints),
      };
    });
    if (cdpHit) return cdpHit;
  }

  return null;
}

/**
 * Sends a single CDP command over Node 22's built-in WebSocket.
 */
export function sendCdpCommand(wsUrl, method, params = {}, timeoutMs = 15_000) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    const id = 1;
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { ws.close(); } catch { /* ignore */ }
      reject(new Error(`CDP timeout waiting for ${method}`));
    }, timeoutMs);
    timer.unref?.();

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { ws.close(); } catch { /* ignore */ }
      if (err) reject(err);
      else resolve(val);
    };

    ws.addEventListener('open', () => {
      ws.send(JSON.stringify({ id, method, params }));
    });
    ws.addEventListener('message', (ev) => {
      try {
        const msg = JSON.parse(String(ev.data));
        if (msg.id !== id) return;
        if (msg.error) finish(new Error(msg.error.message || JSON.stringify(msg.error)));
        else finish(null, msg.result || {});
      } catch {
        // ignore unrelated frames
      }
    });
    ws.addEventListener('error', () => {
      finish(new Error(`CDP WebSocket error connecting to ${wsUrl}`));
    });
    ws.addEventListener('close', () => {
      if (!settled) finish(new Error(`CDP WebSocket closed before ${method} response`));
    });
  });
}

async function listCdpTabs(cdpUrl) {
  const base = cdpUrl.replace(/\/+$/, '');
  const list = await fetchJson(`${base}/json/list`, {}, 5000);
  if (!Array.isArray(list)) return [];
  return list
    .filter((t) => !t.type || t.type === 'page')
    .map((t) => ({
      id: t.id,
      title: t.title || '',
      url: t.url || '',
      webSocketDebuggerUrl: t.webSocketDebuggerUrl || '',
    }));
}

async function pickCdpTab(cdpUrl, targetId) {
  const tabs = await listCdpTabs(cdpUrl);
  if (targetId) {
    const found = tabs.find((t) => t.id === targetId);
    if (!found) throw new Error(`CDP target not found: ${targetId}`);
    return found;
  }
  if (tabs.length === 0) throw new Error('no open browser tabs found');
  return tabs[0];
}

async function createMcpSession(mcpUrl, timeoutMs = 20_000) {
  const initRes = await fetch(mcpUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'gem-local', version: '1.0.0' } },
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!initRes.ok) {
    throw new Error(`Browser MCP initialize failed with HTTP ${initRes.status}`);
  }
  const sessionId = initRes.headers.get('mcp-session-id');
  await initRes.text().catch(() => {});

  let nextId = 2;
  async function call(toolName, toolArgs = {}) {
    const id = nextId;
    nextId += 1;
    const callRes = await fetch(mcpUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: { name: toolName, arguments: toolArgs },
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!callRes.ok) {
      throw new Error(`Browser MCP tool call "${toolName}" failed with HTTP ${callRes.status}`);
    }
    const body = await parseJsonOrSse(callRes, id);
    if (body.error) {
      throw new Error(`Browser MCP error: ${body.error.message || JSON.stringify(body.error)}`);
    }
    return body.result;
  }

  return { sessionId, call };
}

function toValidPageInt(val) {
  if (typeof val === 'number' && Number.isInteger(val) && val >= 0) return val;
  if (typeof val === 'string' && /^\d+$/.test(val.trim())) return Number(val.trim());
  return null;
}

export function extractPageIdFromResult(result) {
  if (!result || typeof result !== 'object') return null;

  const sc = result.structuredContent;
  if (sc && typeof sc === 'object') {
    const direct = toValidPageInt(sc.page) ?? toValidPageInt(sc.pageId) ?? toValidPageInt(sc.activePage) ?? toValidPageInt(sc.id);
    if (direct !== null) return direct;
    if (sc.page && typeof sc.page === 'object') {
      const nested = toValidPageInt(sc.page.pageId) ?? toValidPageInt(sc.page.page) ?? toValidPageInt(sc.page.id);
      if (nested !== null) return nested;
    }
    const list = Array.isArray(sc.pages) ? sc.pages : (Array.isArray(sc.tabs) ? sc.tabs : null);
    if (list && list.length > 0 && typeof list[0] === 'object') {
      const first = toValidPageInt(list[0].page) ?? toValidPageInt(list[0].pageId) ?? toValidPageInt(list[0].id);
      if (first !== null) return first;
    }
  }

  const content = Array.isArray(result.content) ? result.content : [];
  for (const item of content) {
    if (item?.type !== 'text' || typeof item.text !== 'string') continue;
    const text = item.text.trim();
    if (!text) continue;
    if (text.startsWith('{') || text.startsWith('[')) {
      try {
        const parsed = JSON.parse(text);
        const fromJson = extractPageIdFromResult({ structuredContent: Array.isArray(parsed) ? { pages: parsed } : parsed });
        if (fromJson !== null) return fromJson;
      } catch {
        // fall through to regex parsing
      }
    }
    const patterns = [
      /Active page:\s*\[(\d+)\]/i,
      /"page(?:Id)?"\s*:\s*(\d+)/i,
      /\bpage(?:_id|Id)?\s*[:=]\s*(\d+)\b/i,
      /\bid\s*[:=]\s*(\d+)\b/i,
      /^\s*\[(\d+)\]\s/m,
      /^\s*(\d+)\s*[:.)]\s+https?:\/\//m,
    ];
    for (const re of patterns) {
      const m = text.match(re);
      if (m) {
        const n = toValidPageInt(m[1]);
        if (n !== null) return n;
      }
    }
  }
  return null;
}

async function resolveMcpPageId(session, targetId) {
  const explicit = toValidPageInt(targetId);
  if (explicit !== null) return explicit;

  try {
    const activeRes = await session.call('tabs', { action: 'active' });
    const activePage = extractPageIdFromResult(activeRes);
    if (activePage !== null) return activePage;
  } catch {
    // Fall back to tabs list
  }

  try {
    const listRes = await session.call('tabs', { action: 'list' });
    return extractPageIdFromResult(listRes);
  } catch {
    return null;
  }
}

function normalizeFilePathCandidate(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/^["'`]|["'`]$/g, '');
  if (!trimmed) return null;
  if (trimmed.startsWith('file://')) {
    try {
      return fileURLToPath(trimmed);
    } catch {
      return null;
    }
  }
  return trimmed;
}

export function extractScreenshotFilePath(result) {
  if (!result || typeof result !== 'object') return null;

  const pathKeys = ['path', 'filePath', 'file_path', 'file', 'screenshotPath', 'imagePath', 'uri'];
  const sc = result.structuredContent;
  if (sc && typeof sc === 'object') {
    for (const k of pathKeys) {
      const cand = normalizeFilePathCandidate(sc[k]);
      if (cand && /\.(png|jpe?g|webp|gif|bmp)$/i.test(cand)) return cand;
    }
  }

  const content = Array.isArray(result.content) ? result.content : [];
  for (const item of content) {
    if (item?.type === 'resource' || item?.type === 'resource_link') {
      const uri = item.uri || item.resource?.uri;
      const cand = normalizeFilePathCandidate(uri);
      if (cand && /\.(png|jpe?g|webp|gif|bmp)$/i.test(cand)) return cand;
    }
    if (item?.type !== 'text' || typeof item.text !== 'string') continue;
    const text = item.text.trim();
    if (text.startsWith('{')) {
      try {
        const parsed = JSON.parse(text);
        const fromJson = extractScreenshotFilePath({ structuredContent: parsed });
        if (fromJson) return fromJson;
      } catch {
        // fall through to regex
      }
    }
    const fileUriMatch = text.match(/file:\/\/[^\s"'<>]+\.(?:png|jpe?g|webp|gif|bmp)/i);
    if (fileUriMatch) {
      const cand = normalizeFilePathCandidate(fileUriMatch[0]);
      if (cand) return cand;
    }
    const absPosixMatch = text.match(/(\/[^\s"'<>:]+\.(?:png|jpe?g|webp|gif|bmp))/i);
    if (absPosixMatch) return absPosixMatch[1];
    const absWinMatch = text.match(/([A-Za-z]:\\[^\s"'<>]+\.(?:png|jpe?g|webp|gif|bmp))/i);
    if (absWinMatch) return absWinMatch[1];
  }
  return null;
}

function extractSavedOutputId(result) {
  const fromSc = result?.structuredContent?.output?.id;
  if (typeof fromSc === 'string' && fromSc.trim()) return fromSc.trim();
  const content = Array.isArray(result?.content) ? result.content : [];
  for (const item of content) {
    if (item?.type !== 'text' || typeof item.text !== 'string') continue;
    const m = item.text.match(/Saved output:\s*([A-Za-z0-9_-]+)/i);
    if (m) return m[1];
  }
  return null;
}

function findImagePart(parts) {
  if (!Array.isArray(parts)) return null;
  const byMime = parts.find((p) => typeof p?.mimeType === 'string' && p.mimeType.startsWith('image/'));
  if (byMime) return byMime;
  const byName = parts.find((p) => typeof p?.name === 'string' && /\.(png|jpe?g|webp|gif|bmp)$/i.test(p.name));
  if (byName) return byName;
  return null;
}

async function fetchSavedOutputImage(session, outputId, initialParts = null) {
  let parts = Array.isArray(initialParts) ? initialParts : null;
  let imagePart = findImagePart(parts);

  if (!imagePart) {
    const listed = await session.call('read_output', { outputId });
    parts = listed?.structuredContent?.output?.parts || listed?.structuredContent?.parts || null;
    if (!parts) {
      const txtItem = (listed?.content || []).find((c) => c?.type === 'text' && typeof c.text === 'string' && c.text.trim().startsWith('{'));
      if (txtItem) {
        try {
          const parsed = JSON.parse(txtItem.text);
          parts = parsed?.output?.parts || parsed?.parts || null;
        } catch {
          // ignore
        }
      }
    }
    imagePart = findImagePart(parts);
  }

  if (!imagePart?.name) return null;
  const mimeType = imagePart.mimeType || 'image/png';

  // 1. Try inline image encoding first (BrowserOS Neo supports up to 4 MiB)
  try {
    const imgRes = await session.call('read_output', { outputId, part: imagePart.name, encoding: 'image' });
    const inline = (imgRes?.content || []).find((c) => c?.type === 'image' && typeof c.data === 'string' && c.data.length > 0);
    if (inline) {
      return { data: inline.data, mimeType: inline.mimeType || mimeType };
    }
  } catch {
    // Fall through to chunked base64 transfer
  }

  // 2. Fallback: chunked base64 transfer (capped at 10 MiB binary)
  const MAX_BYTES = 10 * 1024 * 1024;
  const chunks = [];
  let offset = 0;
  let totalBytes = 0;
  for (let i = 0; i < 256; i += 1) {
    const chunkRes = await session.call('read_output', {
      outputId,
      part: imagePart.name,
      encoding: 'base64',
      offset,
      limit: 65536,
    });
    const sc = chunkRes?.structuredContent || {};
    let b64 = typeof sc.data === 'string' ? sc.data : (typeof sc.chunk === 'string' ? sc.chunk : '');
    if (!b64) {
      const txt = (chunkRes?.content || []).find((c) => c?.type === 'text' && typeof c.text === 'string');
      if (txt) b64 = txt.text.trim();
    }
    if (!b64) break;
    const rawBuf = Buffer.from(b64.replace(/\s+/g, ''), 'base64');
    totalBytes += rawBuf.length;
    if (totalBytes > MAX_BYTES) {
      throw new Error(`screenshot exceeds max size (${MAX_BYTES} bytes)`);
    }
    chunks.push(rawBuf);
    const nextOffset = sc.nextOffset ?? sc.next_offset ?? null;
    if (nextOffset === null || nextOffset === undefined || nextOffset <= offset || sc.done === true || sc.eof === true) {
      break;
    }
    offset = nextOffset;
  }

  if (chunks.length === 0) return null;
  return { data: Buffer.concat(chunks).toString('base64'), mimeType };
}

function buildCleanImageResult(imageBlock, { page = null, outputId = null, sourcePath = null } = {}) {
  const cleanBase64 = String(imageBlock.data || '')
    .replace(/^data:image\/[a-z0-9.+-]+;base64,/i, '')
    .replace(/\s+/g, '');
  const mimeType = imageBlock.mimeType || 'image/png';
  const bytes = Buffer.from(cleanBase64, 'base64').length;
  return {
    isError: false,
    content: [
      { type: 'image', data: cleanBase64, mimeType },
      {
        type: 'text',
        text: JSON.stringify({
          ok: true,
          backend: 'mcp',
          ...(page !== null && page !== undefined ? { page } : {}),
          mimeType,
          bytes,
          base64_length: cleanBase64.length,
          ...(outputId ? { output_id: outputId } : {}),
          ...(sourcePath ? { source_path: sourcePath } : {}),
        }, null, 2),
      },
    ],
  };
}

export async function normalizeMcpScreenshotResult(result, config, { session = null, page = null } = {}) {
  if (!result || typeof result !== 'object') return result;
  const content = Array.isArray(result.content) ? result.content : [];
  const outputId = extractSavedOutputId(result);

  // 1. Already contains an inline MCP image block -> strip Saved output / Tip noise & return clean image result
  const existingImg = content.find((c) => c?.type === 'image' && typeof c.data === 'string' && c.data.length > 0);
  if (existingImg) {
    return buildCleanImageResult(
      { data: existingImg.data, mimeType: existingImg.mimeType || 'image/png' },
      { page, outputId },
    );
  }

  // 2. Saved output reference -> fetch image via upstream `read_output` tool
  if (outputId && session) {
    try {
      const initialParts = result.structuredContent?.output?.parts || null;
      const fetched = await fetchSavedOutputImage(session, outputId, initialParts);
      if (fetched) {
        return buildCleanImageResult(fetched, { page, outputId });
      }
    } catch {
      // Fall through to data-URI and disk-path fallbacks
    }
  }

  // 3. Inline data URI inside text block
  for (const item of content) {
    if (item?.type !== 'text' || typeof item.text !== 'string') continue;
    const dataUriMatch = item.text.match(/data:(image\/(?:png|jpeg|webp|gif|bmp));base64,([A-Za-z0-9+/=\s]+)/i);
    if (dataUriMatch) {
      return buildCleanImageResult(
        { data: dataUriMatch[2].replace(/\s+/g, ''), mimeType: dataUriMatch[1].toLowerCase() },
        { page, outputId },
      );
    }
  }

  // 4. Disk-saved screenshot path reference -> read image and inline as MCP image block
  const filePath = extractScreenshotFilePath(result);
  if (filePath) {
    try {
      const realPath = await realpathSafe(filePath);
      if (config && (await isSelfProtected(realPath, config))) {
        return result;
      }
      const st = await fs.stat(realPath);
      if (st.isFile()) {
        const fh = await fs.open(realPath, 'r');
        const head = Buffer.alloc(Math.min(16, st.size));
        try {
          if (head.length > 0) await fh.read(head, 0, head.length, 0);
        } finally {
          await fh.close();
        }
        const media = detectMediaType(realPath, head);
        if (media.kind === 'image') {
          const img = await readImageFile(realPath, st, media.mimeType);
          return buildCleanImageResult(
            { data: img.base64, mimeType: img.mimeType },
            { page, outputId, sourcePath: realPath },
          );
        }
      }
    } catch {
      // Leave original result untouched if referenced file cannot be read
    }
  }

  return result;
}

export class BrowserController {
  constructor(config, { listPortsFn = null, probeTimeoutMs = 800 } = {}) {
    this.config = config;
    this.listPortsFn = listPortsFn || (() => listPorts({ limit: 300 }));
    this.probeTimeoutMs = probeTimeoutMs;
    this._cache = new Map();
    this._extraExcludePorts = [];
  }

  setExcludePorts(ports = []) {
    this._extraExcludePorts = ports.filter((p) => Number.isInteger(p) && p > 0);
  }

  _resolveProfile(args = {}) {
    const name = args.profile || this.config.browser?.default_profile || 'browseros-neo';
    const base = this.config.browser?.profiles?.[name] || {
      protocol: 'auto',
      mcp_url: '',
      cdp_url: '',
      launch_command: '',
      launch_args: [],
    };
    const explicitMcp = args.mcp_url || base.mcp_url || '';
    const explicitCdp = args.cdp_url || base.cdp_url || '';
    return {
      name,
      protocol: args.protocol || base.protocol || 'auto',
      mcp_url: explicitMcp,
      cdp_url: explicitCdp,
      hasExplicit: Boolean(explicitMcp || explicitCdp),
      launch_command: base.launch_command || '',
      launch_args: Array.isArray(base.launch_args) ? base.launch_args : [],
    };
  }

  _getExcludePorts() {
    const out = [...this._extraExcludePorts];
    if (Number.isInteger(this.config.mcp_port) && this.config.mcp_port > 0) out.push(this.config.mcp_port);
    if (Number.isInteger(this.config.admin_port) && this.config.admin_port > 0) out.push(this.config.admin_port);
    return out;
  }

  async _resolveEndpoint(profile, { forceRefresh = false } = {}) {
    // 1. Explicit URL from tool args or config.json always wins
    if (profile.hasExplicit) {
      if (profile.protocol === 'mcp') {
        if (!profile.mcp_url) throw new Error(`profile "${profile.name}" has no mcp_url`);
        return { backend: 'mcp', mcp_url: profile.mcp_url, cdp_url: '', source: 'explicit', cached: false, serverName: '' };
      }
      if (profile.protocol === 'cdp') {
        if (!profile.cdp_url) throw new Error(`profile "${profile.name}" has no cdp_url`);
        return { backend: 'cdp', mcp_url: '', cdp_url: profile.cdp_url, source: 'explicit', cached: false, serverName: '' };
      }
      if (profile.mcp_url) {
        const mcpProbe = await probeMcpEndpoint(profile.mcp_url, this.probeTimeoutMs);
        if (mcpProbe.ok) {
          return { backend: 'mcp', mcp_url: profile.mcp_url, cdp_url: profile.cdp_url, source: 'explicit', cached: false, serverName: mcpProbe.serverName };
        }
      }
      if (profile.cdp_url) {
        return { backend: 'cdp', mcp_url: profile.mcp_url, cdp_url: profile.cdp_url, source: 'explicit', cached: false, serverName: '' };
      }
      return { backend: 'mcp', mcp_url: profile.mcp_url, cdp_url: '', source: 'explicit', cached: false, serverName: '' };
    }

    // 2. Cached auto-discovered endpoint
    if (!forceRefresh && this._cache.has(profile.name)) {
      const cached = this._cache.get(profile.name);
      if (profile.protocol === 'auto' || profile.protocol === cached.backend) {
        return { ...cached, cached: true };
      }
    }

    // 3. Live local listening port scan with MCP initialize / CDP handshake
    const found = await discoverByPortScan({
      profileName: profile.name,
      protocol: profile.protocol,
      excludePorts: this._getExcludePorts(),
      listPortsFn: this.listPortsFn,
      probeTimeoutMs: this.probeTimeoutMs,
    });
    if (found) {
      const entry = {
        backend: found.backend,
        mcp_url: found.mcp_url || '',
        cdp_url: found.cdp_url || '',
        source: 'port-scan',
        serverName: found.serverName || '',
      };
      this._cache.set(profile.name, entry);
      return { ...entry, cached: false };
    }

    throw new Error(
      `could not auto-discover browser "${profile.name}" via local listening port scan. Ensure the browser is running or set browser.profiles.${profile.name}.mcp_url / cdp_url in config.json.`,
    );
  }

  async _runWithEndpoint(endpoint, profile, action, args) {
    if (endpoint.backend === 'mcp') {
      return this._executeMcp({ ...profile, mcp_url: endpoint.mcp_url }, action, args);
    }
    return this._executeCdp({ ...profile, cdp_url: endpoint.cdp_url }, action, args);
  }

  async execute(args = {}) {
    const action = args.action || 'status';
    const profile = this._resolveProfile(args);

    if (action === 'status') {
      let endpoint = null;
      let discoverError = null;
      try {
        endpoint = await this._resolveEndpoint(profile, { forceRefresh: true });
      } catch (err) {
        discoverError = err.message;
      }
      let mcpOk = false;
      let cdpOk = false;
      let tabCount = null;
      let serverName = endpoint?.serverName || '';

      if (endpoint?.mcp_url) {
        const probe = await probeMcpEndpoint(endpoint.mcp_url, this.probeTimeoutMs);
        mcpOk = probe.ok;
        if (probe.serverName) serverName = probe.serverName;
      }
      if (endpoint?.cdp_url) {
        try {
          const tabs = await listCdpTabs(endpoint.cdp_url);
          cdpOk = true;
          tabCount = tabs.length;
        } catch {
          cdpOk = false;
        }
      }

      return {
        kind: 'json',
        data: {
          profile: profile.name,
          protocol: profile.protocol,
          source: endpoint?.source || null,
          backend: endpoint?.backend || null,
          cached: Boolean(endpoint?.cached),
          mcp_url: endpoint?.mcp_url || null,
          mcp_reachable: mcpOk,
          cdp_url: endpoint?.cdp_url || null,
          cdp_reachable: cdpOk,
          server_name: serverName || null,
          tab_count: tabCount,
          launch_command: profile.launch_command || null,
          ...(discoverError ? { error: discoverError } : {}),
        },
      };
    }

    if (action === 'launch') {
      if (!profile.launch_command) {
        throw new Error(`no launch_command configured for browser profile "${profile.name}"`);
      }
      const launchArgs = [...profile.launch_args];
      if (profile.cdp_url && !launchArgs.some((a) => a.startsWith('--remote-debugging-port='))) {
        try {
          const port = new URL(profile.cdp_url).port;
          if (port) launchArgs.push(`--remote-debugging-port=${port}`);
        } catch {
          // ignore
        }
      }
      const child = spawn(profile.launch_command, launchArgs, {
        stdio: 'ignore',
        detached: true,
        shell: false,
        windowsHide: false,
      });
      child.on('error', () => {});
      child.unref();
      this._cache.delete(profile.name);
      return {
        kind: 'json',
        data: { ok: true, profile: profile.name, command: profile.launch_command, args: launchArgs, pid: child.pid ?? null },
      };
    }

    const endpoint = await this._resolveEndpoint(profile);
    try {
      return await this._runWithEndpoint(endpoint, profile, action, args);
    } catch (err) {
      // If an auto-discovered/cached endpoint stopped responding (e.g. browser restarted on new port),
      // invalidate cache, re-discover live, and retry once.
      if (!profile.hasExplicit && endpoint.source !== 'explicit') {
        this._cache.delete(profile.name);
        const refreshed = await this._resolveEndpoint(profile, { forceRefresh: true });
        return await this._runWithEndpoint(refreshed, profile, action, args);
      }
      throw err;
    }
  }

  async _executeMcp(profile, action, args) {
    const session = await createMcpSession(profile.mcp_url);

    if (args.mcp_tool) {
      let toolArgs = args.mcp_args ? { ...args.mcp_args } : {};
      let resolvedPage = toValidPageInt(toolArgs.page);
      if (args.mcp_tool === 'screenshot') {
        if (resolvedPage === null) {
          resolvedPage = await resolveMcpPageId(session, args.target_id);
        }
        const defaults = buildMcpScreenshotArgs(
          {
            format: toolArgs.format ?? args.format,
            quality: toolArgs.quality ?? args.quality,
            full_page: toolArgs.fullPage ?? args.full_page,
            max_width: args.max_width,
          },
          resolvedPage,
        );
        toolArgs = {
          ...defaults,
          ...toolArgs,
          ...(resolvedPage !== null && toolArgs.page === undefined ? { page: resolvedPage } : {}),
          ...(toolArgs.format === undefined ? { format: defaults.format } : {}),
          ...(defaults.quality !== undefined && toolArgs.quality === undefined && toolArgs.format !== 'png'
            ? { quality: defaults.quality }
            : {}),
          ...(defaults.size !== undefined && toolArgs.size === undefined && !toolArgs.fullPage
            ? { size: defaults.size }
            : {}),
        };
      }
      const res = await session.call(args.mcp_tool, toolArgs);
      const normalized = args.mcp_tool === 'screenshot'
        ? await normalizeMcpScreenshotResult(res, this.config, { session, page: resolvedPage })
        : res;
      return { kind: 'mcp_raw', result: normalized };
    }

    switch (action) {
      case 'tabs': {
        const res = await session.call('tabs', { action: 'list' });
        return { kind: 'mcp_raw', result: res };
      }
      case 'open': {
        const safeUrl = assertHttpUrl(args.url);
        if (args.new_tab) {
          const res = await session.call('tabs', { action: 'new', url: safeUrl });
          return { kind: 'mcp_raw', result: res };
        }
        const page = await resolveMcpPageId(session, args.target_id);
        if (page === null) {
          const res = await session.call('tabs', { action: 'new', url: safeUrl });
          return { kind: 'mcp_raw', result: res };
        }
        const res = await session.call('navigate', { page, action: 'url', url: safeUrl });
        return { kind: 'mcp_raw', result: res };
      }
      case 'screenshot': {
        const page = await resolveMcpPageId(session, args.target_id);
        if (page === null) throw new Error('no active browser page found for screenshot');
        const res = await session.call('screenshot', buildMcpScreenshotArgs(args, page));
        const normalized = await normalizeMcpScreenshotResult(res, this.config, { session, page });
        return { kind: 'mcp_raw', result: normalized };
      }
      case 'text': {
        const page = await resolveMcpPageId(session, args.target_id);
        if (page === null) throw new Error('no active browser page found for text read');
        const res = await session.call('read', {
          page,
          format: 'text',
          ...(args.selector ? { selector: args.selector } : {}),
        });
        return { kind: 'mcp_raw', result: res };
      }
      case 'click': {
        const page = await resolveMcpPageId(session, args.target_id);
        if (page === null) throw new Error('no active browser page found for click');
        if (typeof args.x === 'number' && typeof args.y === 'number') {
          const res = await session.call('act', { page, kind: 'click_at', x: args.x, y: args.y });
          return { kind: 'mcp_raw', result: res };
        }
        const res = await session.call('act', { page, kind: 'click', ref: args.selector });
        return { kind: 'mcp_raw', result: res };
      }
      case 'type': {
        const page = await resolveMcpPageId(session, args.target_id);
        if (page === null) throw new Error('no active browser page found for type');
        if (args.selector) {
          const res = await session.call('act', {
            page,
            kind: 'fill',
            ref: args.selector,
            value: String(args.text ?? ''),
            ...(args.clear !== undefined ? { clear: Boolean(args.clear) } : {}),
          });
          if (args.submit) {
            await session.call('act', { page, kind: 'press', key: 'Enter' });
          }
          return { kind: 'mcp_raw', result: res };
        }
        const res = await session.call('act', { page, kind: 'type', text: String(args.text ?? '') });
        return { kind: 'mcp_raw', result: res };
      }
      case 'eval': {
        const page = await resolveMcpPageId(session, args.target_id);
        if (page === null) throw new Error('no active browser page found for eval');
        const res = await session.call('evaluate_in_page', {
          page,
          code: String(args.expression ?? ''),
        });
        return { kind: 'mcp_raw', result: res };
      }
      case 'close': {
        const page = await resolveMcpPageId(session, args.target_id);
        if (page === null) throw new Error('no active browser page found for close');
        const res = await session.call('tabs', { action: 'close', page });
        return { kind: 'mcp_raw', result: res };
      }
      default:
        throw new Error(`unsupported browser action: ${action}`);
    }
  }

  async _executeCdp(profile, action, args) {
    const base = profile.cdp_url.replace(/\/+$/, '');
    switch (action) {
      case 'tabs': {
        const tabs = await listCdpTabs(base);
        return {
          kind: 'json',
          data: { profile: profile.name, backend: 'cdp', tabs: tabs.map(({ id, title, url }) => ({ id, title, url })) },
        };
      }
      case 'open': {
        const safeUrl = assertHttpUrl(args.url);
        let tab;
        if (args.new_tab) {
          tab = await fetchJson(`${base}/json/new?${encodeURIComponent(safeUrl)}`, { method: 'PUT' }, 8000);
          return {
            kind: 'json',
            data: { ok: true, profile: profile.name, backend: 'cdp', id: tab.id, url: tab.url || safeUrl, title: tab.title || '' },
          };
        }
        tab = await pickCdpTab(base, args.target_id);
        await sendCdpCommand(tab.webSocketDebuggerUrl, 'Page.navigate', { url: safeUrl });
        return {
          kind: 'json',
          data: { ok: true, profile: profile.name, backend: 'cdp', id: tab.id, url: safeUrl },
        };
      }
      case 'screenshot': {
        const tab = await pickCdpTab(base, args.target_id);
        const format = args.format === 'png' ? 'png' : (args.format === 'jpeg' ? 'jpeg' : DEFAULT_SCREENSHOT_FORMAT);
        const res = await sendCdpCommand(tab.webSocketDebuggerUrl, 'Page.captureScreenshot', {
          format,
          ...(format === 'jpeg' ? { quality: clampInt(args.quality, 10, 100, DEFAULT_SCREENSHOT_QUALITY) } : {}),
          captureBeyondViewport: Boolean(args.full_page),
        });
        return {
          kind: 'image',
          data: res.data,
          mimeType: format === 'jpeg' ? 'image/jpeg' : 'image/png',
          meta: { profile: profile.name, backend: 'cdp', id: tab.id, url: tab.url, format },
        };
      }
      case 'text': {
        const tab = await pickCdpTab(base, args.target_id);
        const maxChars = Math.max(100, Math.min(200_000, Number(args.max_chars ?? 20_000)));
        const selJson = args.selector ? JSON.stringify(args.selector) : 'null';
        const expr = `(() => { const el = ${selJson} ? document.querySelector(${selJson}) : document.body; return { title: document.title, url: location.href, text: el ? (el.innerText || el.textContent || '') : '' }; })()`;
        const res = await sendCdpCommand(tab.webSocketDebuggerUrl, 'Runtime.evaluate', { expression: expr, returnByValue: true });
        const val = res.result?.value || {};
        const rawText = String(val.text || '');
        return {
          kind: 'json',
          data: {
            profile: profile.name,
            backend: 'cdp',
            id: tab.id,
            title: val.title || '',
            url: val.url || tab.url,
            truncated: rawText.length > maxChars,
            text: rawText.length > maxChars ? `${rawText.slice(0, maxChars)}…` : rawText,
          },
        };
      }
      case 'click': {
        const tab = await pickCdpTab(base, args.target_id);
        if (typeof args.x === 'number' && typeof args.y === 'number') {
          await sendCdpCommand(tab.webSocketDebuggerUrl, 'Input.dispatchMouseEvent', { type: 'mousePressed', x: args.x, y: args.y, button: 'left', clickCount: 1 });
          await sendCdpCommand(tab.webSocketDebuggerUrl, 'Input.dispatchMouseEvent', { type: 'mouseReleased', x: args.x, y: args.y, button: 'left', clickCount: 1 });
          return { kind: 'json', data: { ok: true, backend: 'cdp', id: tab.id, x: args.x, y: args.y } };
        }
        if (!args.selector) throw new Error('browser click requires selector or x/y coordinates');
        const selJson = JSON.stringify(args.selector);
        const expr = `(() => { const el = document.querySelector(${selJson}); if (!el) return { found: false }; el.scrollIntoView({ block: 'center' }); el.click(); return { found: true, tag: el.tagName }; })()`;
        const res = await sendCdpCommand(tab.webSocketDebuggerUrl, 'Runtime.evaluate', { expression: expr, returnByValue: true });
        const val = res.result?.value || {};
        if (!val.found) throw new Error(`element not found for selector: ${args.selector}`);
        return { kind: 'json', data: { ok: true, backend: 'cdp', id: tab.id, selector: args.selector, tag: val.tag } };
      }
      case 'type': {
        const tab = await pickCdpTab(base, args.target_id);
        if (!args.selector) throw new Error('browser type requires selector');
        const selJson = JSON.stringify(args.selector);
        const txtJson = JSON.stringify(String(args.text ?? ''));
        const clear = args.clear !== false;
        const submit = Boolean(args.submit);
        const expr = `(() => { const el = document.querySelector(${selJson}); if (!el) return { found: false }; el.focus(); const next = ${clear ? txtJson : `(el.value || '') + ${txtJson}`}; el.value = next; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); if (${submit} && el.form) { el.form.requestSubmit ? el.form.requestSubmit() : el.form.submit(); } return { found: true, length: String(el.value || '').length }; })()`;
        const res = await sendCdpCommand(tab.webSocketDebuggerUrl, 'Runtime.evaluate', { expression: expr, returnByValue: true });
        const val = res.result?.value || {};
        if (!val.found) throw new Error(`element not found for selector: ${args.selector}`);
        return { kind: 'json', data: { ok: true, backend: 'cdp', id: tab.id, selector: args.selector, length: val.length, submitted: submit } };
      }
      case 'eval': {
        const tab = await pickCdpTab(base, args.target_id);
        if (typeof args.expression !== 'string' || !args.expression.trim()) {
          throw new Error('browser eval requires expression');
        }
        const res = await sendCdpCommand(tab.webSocketDebuggerUrl, 'Runtime.evaluate', {
          expression: args.expression,
          awaitPromise: true,
          returnByValue: true,
        });
        if (res.exceptionDetails) {
          throw new Error(res.exceptionDetails.text || 'JS evaluation error');
        }
        return { kind: 'json', data: { ok: true, backend: 'cdp', id: tab.id, value: res.result?.value } };
      }
      case 'close': {
        if (!args.target_id) throw new Error('browser close requires target_id');
        const res = await fetch(`${base}/json/close/${encodeURIComponent(args.target_id)}`, { signal: AbortSignal.timeout(5000) });
        return { kind: 'json', data: { ok: res.ok, backend: 'cdp', id: args.target_id } };
      }
      default:
        throw new Error(`unsupported browser action: ${action}`);
    }
  }
}
