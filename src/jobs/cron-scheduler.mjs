import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { chmodSafe, ensurePrivateDir } from '../config.mjs';
import { evaluateCommand } from '../security/cmd-guard.mjs';
import { resolveExistingPath } from '../security/path-guard.mjs';

const IS_WIN = process.platform === 'win32';

function parseCronField(expr, min, max) {
  const values = new Set();
  for (const part of String(expr).split(',')) {
    const trimmed = part.trim();
    if (!trimmed) throw new Error(`empty cron field part in "${expr}"`);
    let rangePart = trimmed;
    let step = 1;
    if (trimmed.includes('/')) {
      const [r, s] = trimmed.split('/');
      rangePart = r;
      step = Number(s);
      if (!Number.isInteger(step) || step <= 0) {
        throw new Error(`invalid cron step "${s}" in "${expr}"`);
      }
    }
    let start = min;
    let end = max;
    if (rangePart !== '*') {
      if (rangePart.includes('-')) {
        const [a, b] = rangePart.split('-').map(Number);
        if (!Number.isInteger(a) || !Number.isInteger(b) || a < min || b > max || a > b) {
          throw new Error(`invalid cron range "${rangePart}" in "${expr}"`);
        }
        start = a;
        end = b;
      } else {
        const v = Number(rangePart);
        if (!Number.isInteger(v) || v < min || v > max) {
          throw new Error(`invalid cron value "${rangePart}" in "${expr}"`);
        }
        start = v;
        end = rangePart.includes('/') ? max : v;
      }
    }
    for (let i = start; i <= end; i += step) {
      values.add(i);
    }
  }
  return values;
}

export function parseSchedule(expr) {
  const trimmed = String(expr || '').trim();
  if (!trimmed) throw new Error('schedule expression is required');

  const lower = trimmed.toLowerCase();
  if (lower === '@hourly') return parseSchedule('0 * * * *');
  if (lower === '@daily' || lower === '@midnight') return parseSchedule('0 0 * * *');
  if (lower === '@weekly') return parseSchedule('0 0 * * 0');
  if (lower.startsWith('@every ')) {
    const m = lower.match(/^@every\s+(\d+)(s|m|h)$/);
    if (!m) throw new Error(`invalid @every schedule: "${trimmed}" (use e.g. "@every 60s", "@every 5m", "@every 1h")`);
    const n = Number(m[1]);
    const mult = m[2] === 's' ? 1000 : (m[2] === 'm' ? 60_000 : 3_600_000);
    const intervalMs = n * mult;
    if (intervalMs < 5000) throw new Error('@every interval must be at least 5s');
    return { kind: 'interval', raw: trimmed, intervalMs };
  }

  const parts = trimmed.split(/\s+/);
  if (parts.length !== 5) {
    throw new Error(`invalid cron expression "${trimmed}" (expected 5 fields, @hourly/@daily/@weekly, or @every <N><s|m|h>)`);
  }
  return {
    kind: 'cron',
    raw: trimmed,
    minute: parseCronField(parts[0], 0, 59),
    hour: parseCronField(parts[1], 0, 23),
    dom: parseCronField(parts[2], 1, 31),
    month: parseCronField(parts[3], 1, 12),
    dow: parseCronField(parts[4], 0, 6),
  };
}

export function matchesCron(parsed, date) {
  if (parsed.kind !== 'cron') return false;
  return parsed.minute.has(date.getMinutes())
    && parsed.hour.has(date.getHours())
    && parsed.dom.has(date.getDate())
    && parsed.month.has(date.getMonth() + 1)
    && parsed.dow.has(date.getDay());
}

export class CronScheduler {
  constructor({ cronPath, config, bashRunner, audit, tickIntervalMs = 15_000 }) {
    this.cronPath = path.resolve(cronPath);
    this.config = config;
    this.bashRunner = bashRunner;
    this.audit = audit;
    this.tickIntervalMs = tickIntervalMs;
    this.jobs = [];
    this._timer = null;
    this._saveQueue = Promise.resolve();
  }

  async init() {
    await ensurePrivateDir(path.dirname(this.cronPath));
    try {
      const raw = await fs.readFile(this.cronPath, 'utf8');
      const parsed = JSON.parse(raw);
      this.jobs = Array.isArray(parsed.jobs) ? parsed.jobs : [];
    } catch {
      this.jobs = [];
    }

    if (this.tickIntervalMs > 0) {
      this._timer = setInterval(() => {
        this.tick().catch(() => {});
      }, this.tickIntervalMs);
      this._timer.unref?.();
    }
  }

  _persist() {
    const snapshot = JSON.stringify({ version: 1, jobs: this.jobs }, null, 2) + '\n';
    const op = this._saveQueue.then(async () => {
      const dir = path.dirname(this.cronPath);
      await ensurePrivateDir(dir);
      const tmp = path.join(dir, `.cron.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`);
      await fs.writeFile(tmp, snapshot, { encoding: 'utf8', mode: IS_WIN ? undefined : 0o600 });
      await chmodSafe(tmp, 0o600);
      await fs.rename(tmp, this.cronPath);
      await chmodSafe(this.cronPath, 0o600);
    });
    this._saveQueue = op.catch(() => {});
    return op;
  }

  listJobs() {
    return this.jobs.map((j) => ({ ...j }));
  }

  async addJob({ name, schedule, command, cwd, enabled = true }) {
    if (typeof command !== 'string' || !command.trim()) {
      throw new Error('cron command must be a non-empty string');
    }
    parseSchedule(schedule);

    const check = evaluateCommand(command, this.config);
    if (check.level === 'deny') {
      throw new Error(`cron command blocked by safety policy: ${check.reasons.join('; ')}`);
    }

    const cwdInput = cwd || (this.config.allowed_roots.length === 1 ? this.config.allowed_roots[0].path : null);
    if (!cwdInput) {
      throw new Error('cron add requires cwd when allowed_roots has 0 or multiple entries');
    }
    const { targetReal: cwdReal } = await resolveExistingPath(cwdInput, 'ro', this.config);

    const job = {
      id: `cron_${crypto.randomBytes(4).toString('hex')}`,
      name: String(name || command.slice(0, 40)).trim(),
      schedule: String(schedule).trim(),
      command: command.trim(),
      cwd: cwdReal,
      enabled: Boolean(enabled),
      created_at: new Date().toISOString(),
      last_slot: null,
      last_run_at: null,
      last_exit_code: null,
      last_stdout_tail: '',
      last_stderr_tail: '',
      run_count: 0,
    };
    this.jobs.push(job);
    await this._persist();
    return { ...job };
  }

  async removeJob(id) {
    const idx = this.jobs.findIndex((j) => j.id === id);
    if (idx === -1) return { found: false };
    const [removed] = this.jobs.splice(idx, 1);
    await this._persist();
    return { found: true, removed };
  }

  async setEnabled(id, enabled) {
    const job = this.jobs.find((j) => j.id === id);
    if (!job) return null;
    job.enabled = Boolean(enabled);
    await this._persist();
    return { ...job };
  }

  async _executeJob(job, trigger = 'schedule') {
    const start = Date.now();
    const check = evaluateCommand(job.command, this.config);
    if (check.level === 'deny') {
      job.last_run_at = new Date().toISOString();
      job.last_exit_code = -1;
      job.last_stderr_tail = `blocked by safety policy: ${check.reasons.join('; ')}`;
      await this._persist();
      await this.audit.log({
        event: 'cron_run',
        tool: 'cron',
        decision: 'denied_policy',
        approver_channel: trigger,
        params_summary: { id: job.id, name: job.name, command: job.command.slice(0, 180) },
        error: check.reasons.join('; '),
      });
      return { ...job };
    }

    try {
      const { targetReal: cwdReal } = await resolveExistingPath(job.cwd, 'ro', this.config);
      const res = await this.bashRunner.run({
        command: job.command,
        cwd: cwdReal,
        background: false,
      });
      job.last_run_at = new Date().toISOString();
      job.last_exit_code = res.exit_code ?? null;
      job.last_stdout_tail = String(res.stdout || res.stdout_tail || '').slice(-1000);
      job.last_stderr_tail = String(res.stderr || res.stderr_tail || '').slice(-1000);
      job.run_count += 1;
      await this._persist();
      await this.audit.log({
        event: 'cron_run',
        tool: 'cron',
        decision: 'auto_allowed',
        approver_channel: trigger,
        duration_ms: Date.now() - start,
        exit_code: job.last_exit_code,
        params_summary: { id: job.id, name: job.name, schedule: job.schedule },
      });
      return { ...job };
    } catch (err) {
      job.last_run_at = new Date().toISOString();
      job.last_exit_code = -1;
      job.last_stderr_tail = String(err.message).slice(0, 500);
      await this._persist();
      await this.audit.log({
        event: 'cron_run',
        tool: 'cron',
        decision: 'denied_policy',
        approver_channel: trigger,
        params_summary: { id: job.id, name: job.name },
        error: err.message,
      });
      return { ...job };
    }
  }

  async runNow(id) {
    const job = this.jobs.find((j) => j.id === id);
    if (!job) throw new Error(`unknown cron job id: ${id}`);
    return this._executeJob(job, 'manual');
  }

  async tick(nowMs = Date.now()) {
    const now = new Date(nowMs);
    const minuteSlot = `${now.getFullYear()}-${now.getMonth() + 1}-${now.getDate()} ${now.getHours()}:${now.getMinutes()}`;
    const ran = [];

    for (const job of this.jobs) {
      if (!job.enabled) continue;
      let parsed;
      try {
        parsed = parseSchedule(job.schedule);
      } catch {
        continue;
      }

      let due = false;
      let slot = null;
      if (parsed.kind === 'cron') {
        if (matchesCron(parsed, now) && job.last_slot !== minuteSlot) {
          due = true;
          slot = minuteSlot;
        }
      } else if (parsed.kind === 'interval') {
        const lastMs = job.last_run_at ? Date.parse(job.last_run_at) : 0;
        if (!lastMs || nowMs - lastMs >= parsed.intervalMs) {
          due = true;
          slot = String(nowMs);
        }
      }

      if (due) {
        job.last_slot = slot;
        ran.push(await this._executeJob(job, 'schedule'));
      }
    }
    return ran;
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}
