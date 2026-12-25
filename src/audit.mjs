import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { chmodSafe, ensurePrivateDir } from './config.mjs';

function truncate(str, max = 180) {
  if (typeof str !== 'string') return '';
  if (str.length <= max) return str;
  return `${str.slice(0, max)}…(${str.length} chars)`;
}

/**
 * Generates a compact, secret-free summary of tool arguments for audit logs.
 * Never logs raw file bodies, secrets, tokens, or pairing codes.
 */
export function summarizeParams(tool, args = {}) {
  switch (tool) {
    case 'read':
      return {
        path: truncate(args.path, 300),
        offset: args.offset ?? null,
        limit: args.limit ?? null,
      };
    case 'write':
      return {
        path: truncate(args.path, 300),
        content_bytes: typeof args.content === 'string' ? Buffer.byteLength(args.content, 'utf8') : 0,
      };
    case 'edit':
      return {
        path: truncate(args.path, 300),
        old_bytes: typeof args.old_text === 'string' ? Buffer.byteLength(args.old_text, 'utf8') : 0,
        new_bytes: typeof args.new_text === 'string' ? Buffer.byteLength(args.new_text, 'utf8') : 0,
        replace_all: Boolean(args.replace_all),
      };
    case 'bash':
      return {
        action: args.action || 'run',
        cwd: args.cwd ? truncate(args.cwd, 200) : null,
        command: args.command ? truncate(args.command, 240) : null,
        job_id: args.job_id || null,
        background: Boolean(args.background),
      };
    case 'search':
      return {
        mode: args.mode || 'grep',
        path: args.path ? truncate(args.path, 200) : null,
        pattern: args.pattern ? truncate(args.pattern, 120) : null,
        glob: args.glob ? truncate(args.glob, 120) : null,
      };
    case 'process':
      return {
        action: args.action || 'list',
        pid: args.pid ?? null,
        port: args.port ?? null,
        signal: args.signal ?? null,
        filter: args.filter ? truncate(args.filter, 80) : null,
      };
    case 'clipboard':
      return {
        action: args.action || 'read',
        text_bytes: typeof args.text === 'string' ? Buffer.byteLength(args.text, 'utf8') : 0,
      };
    case 'cron':
      return {
        action: args.action || 'list',
        id: args.id || null,
        name: args.name ? truncate(args.name, 80) : null,
        schedule: args.schedule ? truncate(args.schedule, 60) : null,
        command: args.command ? truncate(args.command, 180) : null,
      };
    case 'browser':
      return {
        action: args.action || 'status',
        profile: args.profile || null,
        url: args.url ? truncate(args.url, 200) : null,
        selector: args.selector ? truncate(args.selector, 100) : null,
        mcp_tool: args.mcp_tool || null,
      };
    default: {
      const safe = {};
      for (const [k, v] of Object.entries(args)) {
        if (/secret|token|code|password|authorization/i.test(k)) {
          safe[k] = '[REDACTED]';
        } else if (typeof v === 'string') {
          safe[k] = truncate(v, 160);
        } else if (typeof v === 'number' || typeof v === 'boolean' || v === null) {
          safe[k] = v;
        }
      }
      return safe;
    }
  }
}

export class AuditLogger {
  constructor(auditFilePath) {
    this.auditFilePath = path.resolve(auditFilePath);
    this._queue = Promise.resolve();
    this._listeners = new Set();
    this._recent = [];
    this._maxRecent = 100;
  }

  onRecord(fn) {
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  async init() {
    await ensurePrivateDir(path.dirname(this.auditFilePath));
    try {
      const text = await fs.readFile(this.auditFilePath, 'utf8');
      const lines = text.trim().split('\n').filter(Boolean);
      const tail = lines.slice(-this._maxRecent);
      this._recent = tail
        .map((line) => {
          try {
            return JSON.parse(line);
          } catch {
            return null;
          }
        })
        .filter(Boolean);
    } catch {
      this._recent = [];
    }
  }

  readRecent(limit = 30) {
    const n = Math.max(1, Math.min(this._maxRecent, limit));
    return this._recent.slice(-n).reverse();
  }

  log(entry) {
    const record = {
      ts: new Date().toISOString(),
      request_id: entry.request_id || crypto.randomUUID(),
      event: entry.event || 'tool_call',
      tool: entry.tool ?? null,
      params_summary: entry.params_summary ?? {},
      decision: entry.decision ?? null,
      approver_channel: entry.approver_channel ?? null,
      matched_rule: entry.matched_rule ?? null,
      client_id: entry.client_id ?? null,
      duration_ms: typeof entry.duration_ms === 'number' ? Math.round(entry.duration_ms) : null,
      exit_code: entry.exit_code ?? null,
      error: entry.error ? truncate(String(entry.error), 300) : null,
    };

    this._recent.push(record);
    if (this._recent.length > this._maxRecent) {
      this._recent.shift();
    }
    for (const fn of this._listeners) {
      try {
        fn(record);
      } catch {
        // Never break audit pipeline for listener errors
      }
    }

    const line = `${JSON.stringify(record)}\n`;
    const op = this._queue.then(async () => {
      await ensurePrivateDir(path.dirname(this.auditFilePath));
      await fs.appendFile(this.auditFilePath, line, { encoding: 'utf8', mode: 0o600 });
      await chmodSafe(this.auditFilePath, 0o600);
    });
    this._queue = op.catch(() => {});
    return op;
  }
}
