import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { isForbiddenPrefix } from './security/cmd-guard.mjs';

const IS_WIN = process.platform === 'win32';

export const DEFAULT_READONLY_COMMANDS = [
  'ls',
  'dir',
  'cat',
  'type',
  'head',
  'tail',
  'wc',
  'grep',
  'rg',
  'findstr',
  'pwd',
  'whoami',
  'uname',
  'stat',
  'tree',
  'find',
  'git status',
  'git diff',
  'git log',
  'git branch',
];

export const DEFAULT_REDIRECT_URIS = [
  'https://vertexaisearch.cloud.google.com/oauth-redirect',
  'https://oauth-redirect.googleusercontent.com/*',
  'https://oauth-redirect-sandbox.googleusercontent.com/*',
  'https://oauth-redirect-test.googleusercontent.com/*',
  'https://gemini.google.com/*',
];

export const DEFAULT_SUPERVISOR = {
  restart_delay_ms: 1000,
  max_restart_delay_ms: 30000,
  stable_reset_ms: 60000,
  health_interval_ms: 15000,
  health_failure_threshold: 3,
};

export const VALID_TUNNEL_TYPES = ['none', 'tailscale_funnel', 'cloudflare_tunnel', 'ngrok'];

export const DEFAULT_TUNNEL = {
  enabled: false,
  type: 'none',
  https_port: null,
  health_url: '',
  check_interval_ms: 30000,
  failure_threshold: 3,
  recover_command: '',
};

/**
 * Returns true only when public_url is a non-placeholder public URL suitable for Gemini Web.
 */
export function isPublicUrlConfigured(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return false;
  let u;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  const host = u.hostname.toLowerCase();
  if (
    host === 'localhost'
    || host === '127.0.0.1'
    || host === '::1'
    || host === '0.0.0.0'
    || host === 'your-tunnel-domain.example.com'
    || host === 'example.com'
    || host.endsWith('.example.com')
  ) {
    return false;
  }
  return u.protocol === 'https:';
}

export const DEFAULT_BROWSER = {
  default_profile: 'browseros-neo',
  profiles: {
    'browseros-neo': {
      protocol: 'auto',
      mcp_url: '',
      cdp_url: '',
      launch_command: '',
      launch_args: [],
    },
    'ego-lite': {
      protocol: 'auto',
      cdp_url: '',
      mcp_url: '',
      launch_command: 'ego-browser',
      launch_args: [],
    },
  },
};

let writeLock = Promise.resolve();

export async function chmodSafe(filePath, mode) {
  if (IS_WIN) return;
  try {
    await fs.chmod(filePath, mode);
  } catch {
    // Ignore on filesystems that don't support POSIX chmod
  }
}

export async function ensurePrivateDir(dirPath) {
  await fs.mkdir(dirPath, { recursive: true, mode: IS_WIN ? undefined : 0o700 });
  await chmodSafe(dirPath, 0o700);
}

function validateAllowedRoots(roots) {
  if (!Array.isArray(roots)) {
    throw new Error('config.allowed_roots must be an array');
  }
  const normalized = [];
  for (const entry of roots) {
    if (!entry || typeof entry !== 'object') {
      throw new Error('each allowed_roots entry must be an object { path, mode }');
    }
    if (typeof entry.path !== 'string' || !entry.path.trim()) {
      throw new Error('allowed_roots[].path must be a non-empty string');
    }
    if (!path.isAbsolute(entry.path)) {
      throw new Error(`allowed_roots[].path must be an absolute path: ${entry.path}`);
    }
    const mode = entry.mode;
    if (mode !== 'ro' && mode !== 'rw') {
      throw new Error(`allowed_roots[].mode must be "ro" or "rw": ${entry.path}`);
    }
    normalized.push({ path: path.resolve(entry.path), mode });
  }
  return normalized;
}

export function validateTrustRules(raw) {
  const input = raw && typeof raw === 'object' ? raw : {};
  const paused = Boolean(input.paused);

  const writeEditDirs = [];
  if (input.write_edit_dirs !== undefined) {
    if (!Array.isArray(input.write_edit_dirs)) {
      throw new Error('trust_rules.write_edit_dirs must be an array');
    }
    for (const d of input.write_edit_dirs) {
      if (typeof d !== 'string' || !d.trim() || !path.isAbsolute(d)) {
        throw new Error(`trust_rules.write_edit_dirs entry must be an absolute path: ${String(d)}`);
      }
      writeEditDirs.push(path.resolve(d));
    }
  }

  const roRaw = input.readonly_commands && typeof input.readonly_commands === 'object'
    ? input.readonly_commands
    : {};
  const roEnabled = Boolean(roRaw.enabled);
  const roCommands = [];
  const rawRoList = Array.isArray(roRaw.commands) ? roRaw.commands : DEFAULT_READONLY_COMMANDS;
  for (const cmd of rawRoList) {
    if (typeof cmd !== 'string' || !cmd.trim()) continue;
    const trimmed = cmd.trim();
    if (isForbiddenPrefix(trimmed)) {
      throw new Error(`forbidden readonly command in trust_rules: "${trimmed}"`);
    }
    roCommands.push(trimmed);
  }

  const commandPrefixes = [];
  if (input.command_prefixes !== undefined) {
    if (!Array.isArray(input.command_prefixes)) {
      throw new Error('trust_rules.command_prefixes must be an array');
    }
    for (const p of input.command_prefixes) {
      if (typeof p !== 'string' || !p.trim()) {
        throw new Error('trust_rules.command_prefixes entries must be non-empty strings');
      }
      const trimmed = p.trim();
      if (isForbiddenPrefix(trimmed)) {
        throw new Error(`forbidden command prefix (bare shell/interpreter/wildcard/high-risk): "${trimmed}"`);
      }
      commandPrefixes.push(trimmed);
    }
  }

  const dedupe = (arr) => [...new Set(arr)];

  return {
    paused,
    write_edit_dirs: dedupe(writeEditDirs),
    readonly_commands: {
      enabled: roEnabled,
      commands: dedupe(roCommands),
    },
    command_prefixes: dedupe(commandPrefixes),
  };
}

function normalizeSupervisor(raw) {
  const s = raw && typeof raw === 'object' ? raw : {};
  return {
    restart_delay_ms: Math.max(50, Math.min(60_000, Number(s.restart_delay_ms ?? DEFAULT_SUPERVISOR.restart_delay_ms))),
    max_restart_delay_ms: Math.max(100, Math.min(300_000, Number(s.max_restart_delay_ms ?? DEFAULT_SUPERVISOR.max_restart_delay_ms))),
    stable_reset_ms: Math.max(500, Math.min(600_000, Number(s.stable_reset_ms ?? DEFAULT_SUPERVISOR.stable_reset_ms))),
    health_interval_ms: Math.max(100, Math.min(300_000, Number(s.health_interval_ms ?? DEFAULT_SUPERVISOR.health_interval_ms))),
    health_failure_threshold: Math.max(1, Math.min(20, Math.round(Number(s.health_failure_threshold ?? DEFAULT_SUPERVISOR.health_failure_threshold)))),
  };
}

function normalizeTunnel(raw) {
  const t = raw && typeof raw === 'object' ? raw : {};
  const rawType = String(t.type || DEFAULT_TUNNEL.type).trim().toLowerCase();
  const type = VALID_TUNNEL_TYPES.includes(rawType) ? rawType : 'none';
  const rawHttpsPort = t.https_port;
  const parsedPort = rawHttpsPort !== null && rawHttpsPort !== undefined && rawHttpsPort !== ''
    ? Math.round(Number(rawHttpsPort))
    : null;
  const httpsPort = parsedPort && Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
    ? parsedPort
    : null;
  return {
    enabled: Boolean(t.enabled) && type !== 'none',
    type,
    https_port: httpsPort,
    health_url: String(t.health_url || '').trim(),
    check_interval_ms: Math.max(100, Math.min(300_000, Number(t.check_interval_ms ?? DEFAULT_TUNNEL.check_interval_ms))),
    failure_threshold: Math.max(1, Math.min(20, Math.round(Number(t.failure_threshold ?? DEFAULT_TUNNEL.failure_threshold)))),
    recover_command: String(t.recover_command || '').trim(),
  };
}

function normalizeBrowser(raw) {
  const b = raw && typeof raw === 'object' ? raw : {};
  const profiles = {};
  for (const [k, v] of Object.entries(DEFAULT_BROWSER.profiles)) {
    profiles[k] = { ...v, launch_args: [...v.launch_args] };
  }
  if (b.profiles && typeof b.profiles === 'object') {
    for (const [name, p] of Object.entries(b.profiles)) {
      if (!p || typeof p !== 'object') continue;
      const base = profiles[name] || { protocol: 'auto', mcp_url: '', cdp_url: '', launch_command: '', launch_args: [] };
      profiles[name] = {
        protocol: ['auto', 'cdp', 'mcp'].includes(p.protocol) ? p.protocol : base.protocol,
        mcp_url: p.mcp_url !== undefined ? String(p.mcp_url || '').trim() : base.mcp_url,
        cdp_url: p.cdp_url !== undefined ? String(p.cdp_url || '').trim() : base.cdp_url,
        launch_command: p.launch_command !== undefined ? String(p.launch_command || '').trim() : base.launch_command,
        launch_args: Array.isArray(p.launch_args) ? p.launch_args.map(String) : base.launch_args,
      };
    }
  }
  return {
    default_profile: String(b.default_profile || DEFAULT_BROWSER.default_profile),
    profiles,
  };
}

export function normalizeConfig(raw, configPath, options = {}) {
  const absConfigPath = path.resolve(configPath);
  const dataDir = options.dataDir
    ? path.resolve(options.dataDir)
    : path.join(path.dirname(absConfigPath), 'data');

  const publicUrl = String(raw.public_url || '').trim().replace(/\/+$/, '');
  const mcpHost = String(raw.mcp_host || '127.0.0.1').trim();
  const mcpPort = Number.isInteger(raw.mcp_port) ? raw.mcp_port : 8787;
  const adminHost = String(raw.admin_host || '127.0.0.1').trim();
  const adminPort = Number.isInteger(raw.admin_port) ? raw.admin_port : 8788;
  const strictPorts = raw.strict_ports === true;

  if (mcpPort < 0 || mcpPort > 65535 || adminPort < 0 || adminPort > 65535) {
    throw new Error('mcp_port and admin_port must be valid TCP ports (0..65535)');
  }

  const rawTimeout = Number(raw.approval_timeout_sec ?? 60);
  const approvalTimeoutSec = options.allowShortTimeout
    ? (Number.isFinite(rawTimeout) && rawTimeout > 0 ? rawTimeout : 60)
    : Math.min(120, Math.max(5, Number.isFinite(rawTimeout) ? Math.round(rawTimeout) : 60));

  const bashRaw = raw.bash && typeof raw.bash === 'object' ? raw.bash : {};
  const bash = {
    shell: String(bashRaw.shell || 'auto'),
    foreground_timeout_ms: Math.max(200, Math.min(300000, Number(bashRaw.foreground_timeout_ms ?? 20000))),
    max_output_bytes: Math.max(4096, Math.min(1024 * 1024, Number(bashRaw.max_output_bytes ?? 65536))),
  };

  const allowedRoots = validateAllowedRoots(raw.allowed_roots ?? []);

  const oauthRaw = raw.oauth && typeof raw.oauth === 'object' ? raw.oauth : {};
  const oauth = {
    allowed_redirect_uris: Array.isArray(oauthRaw.allowed_redirect_uris) && oauthRaw.allowed_redirect_uris.length > 0
      ? oauthRaw.allowed_redirect_uris.map((u) => String(u).trim()).filter(Boolean)
      : [...DEFAULT_REDIRECT_URIS],
    access_token_ttl_sec: Math.max(60, Math.min(86400, Number(oauthRaw.access_token_ttl_sec ?? 1800))),
    refresh_token_ttl_sec: Math.max(300, Math.min(90 * 86400, Number(oauthRaw.refresh_token_ttl_sec ?? 2592000))),
    dcr_enabled: oauthRaw.dcr_enabled !== false,
    max_clients: Math.max(1, Math.min(100, Number(oauthRaw.max_clients ?? 20))),
  };

  const trustRules = validateTrustRules(raw.trust_rules);
  const supervisor = normalizeSupervisor(raw.supervisor);
  const tunnel = normalizeTunnel(raw.tunnel);
  const browser = normalizeBrowser(raw.browser);

  return {
    configPath: absConfigPath,
    dataDir,
    auditPath: path.join(dataDir, 'audit.jsonl'),
    oauthStorePath: path.join(dataDir, 'oauth-store.json'),
    pairingPath: path.join(dataDir, 'pairing.json'),
    cronPath: path.join(dataDir, 'cron-jobs.json'),
    public_url: publicUrl,
    public_url_configured: isPublicUrlConfigured(publicUrl),
    mcp_host: mcpHost,
    mcp_port: mcpPort,
    admin_host: adminHost,
    admin_port: adminPort,
    strict_ports: strictPorts,
    approval_enabled: raw.approval_enabled === true,
    approval_timeout_sec: approvalTimeoutSec,
    bash,
    allowed_roots: allowedRoots,
    oauth,
    trust_rules: trustRules,
    supervisor,
    tunnel,
    browser,
    protected_paths: [absConfigPath, dataDir],
  };
}

export async function loadConfig(configPath, options = {}) {
  const absPath = path.resolve(configPath);
  const text = await fs.readFile(absPath, 'utf8');
  const raw = JSON.parse(text);
  return normalizeConfig(raw, absPath, options);
}

/**
 * Serializes config back to disk atomically (tmp + rename), omitting runtime-only metadata.
 */
export function serializeConfig(config) {
  const obj = {
    public_url: config.public_url,
    mcp_host: config.mcp_host,
    mcp_port: config.mcp_port,
    admin_host: config.admin_host,
    admin_port: config.admin_port,
    strict_ports: Boolean(config.strict_ports),
    approval_enabled: Boolean(config.approval_enabled),
    approval_timeout_sec: config.approval_timeout_sec,
    bash: config.bash,
    allowed_roots: config.allowed_roots,
    oauth: config.oauth,
    trust_rules: config.trust_rules,
  };
  if (config.supervisor) obj.supervisor = config.supervisor;
  if (config.tunnel) obj.tunnel = config.tunnel;
  if (config.browser) obj.browser = config.browser;
  return JSON.stringify(obj, null, 2) + '\n';
}

export function saveConfig(configPath, config) {
  const absPath = path.resolve(configPath);
  const payload = serializeConfig(config);
  const op = writeLock.then(async () => {
    const dir = path.dirname(absPath);
    const tmpPath = path.join(dir, `.config.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`);
    await fs.writeFile(tmpPath, payload, { encoding: 'utf8', mode: IS_WIN ? undefined : 0o600 });
    await chmodSafe(tmpPath, 0o600);
    await fs.rename(tmpPath, absPath);
    await chmodSafe(absPath, 0o600);
  });
  writeLock = op.catch(() => {});
  return op;
}
