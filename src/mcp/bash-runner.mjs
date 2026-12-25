import crypto from 'node:crypto';
import { spawn } from 'node:child_process';

const IS_WIN = process.platform === 'win32';

function appendCapped(bufferState, chunk, maxBytes) {
  const str = chunk.toString('utf8');
  bufferState.text += str;
  const bytes = Buffer.byteLength(bufferState.text, 'utf8');
  if (bytes > maxBytes) {
    bufferState.truncated = true;
    const buf = Buffer.from(bufferState.text, 'utf8');
    bufferState.text = buf.subarray(buf.length - maxBytes).toString('utf8');
  }
}

function tailLines(text, count) {
  if (!text) return '';
  const n = Math.max(1, Math.min(500, Number(count) || 80));
  const lines = text.split('\n');
  if (lines.length <= n) return text;
  return lines.slice(-n).join('\n');
}

function resolveShellInvocation(command, shellConfig) {
  const mode = String(shellConfig || 'auto').toLowerCase();
  if (IS_WIN) {
    if (mode === 'cmd' || mode === 'cmd.exe') {
      return { file: 'cmd.exe', args: ['/d', '/s', '/c', command] };
    }
    return {
      file: mode === 'auto' ? 'powershell.exe' : shellConfig,
      args: ['-NoProfile', '-NonInteractive', '-Command', command],
    };
  }
  if (mode === 'auto') {
    return { file: 'bash', args: ['-c', command] };
  }
  return { file: shellConfig, args: ['-c', command] };
}

function killProcessTree(child) {
  if (!child || child.exitCode !== null || child.killed) return false;
  if (IS_WIN) {
    try {
      const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
      });
      killer.on('error', () => {});
      return true;
    } catch {
      return false;
    }
  }
  try {
    process.kill(-child.pid, 'SIGTERM');
  } catch {
    try {
      child.kill('SIGTERM');
    } catch {
      return false;
    }
  }
  const escalate = setTimeout(() => {
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {
      // already exited
    }
  }, 2000);
  escalate.unref?.();
  return true;
}

export class BashRunner {
  constructor(config) {
    this.config = config;
    this.jobs = new Map();
    this._maxJobs = 50;
  }

  _pruneJobs() {
    if (this.jobs.size <= this._maxJobs) return;
    for (const [id, job] of this.jobs.entries()) {
      if (job.status !== 'running') {
        this.jobs.delete(id);
      }
      if (this.jobs.size <= this._maxJobs) break;
    }
  }

  async run({ command, cwd, background = false, foreground_timeout_ms }) {
    this._pruneJobs();
    const jobId = `job_${crypto.randomBytes(5).toString('hex')}`;
    const maxBytes = this.config.bash.max_output_bytes;
    const fgTimeout = Math.max(
      200,
      Math.min(300_000, Number(foreground_timeout_ms ?? this.config.bash.foreground_timeout_ms)),
    );

    const { file, args } = resolveShellInvocation(command, this.config.bash.shell);
    const env = { ...process.env };
    delete env.HTTP_PROXY;
    delete env.HTTPS_PROXY;
    delete env.ALL_PROXY;
    delete env.http_proxy;
    delete env.https_proxy;
    delete env.all_proxy;

    const stdoutBuf = { text: '', truncated: false };
    const stderrBuf = { text: '', truncated: false };
    const startedAt = Date.now();

    const child = spawn(file, args, {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: !IS_WIN,
      windowsHide: true,
    });

    const job = {
      job_id: jobId,
      command,
      cwd,
      pid: child.pid ?? null,
      status: 'running',
      exit_code: null,
      signal: null,
      started_at: startedAt,
      ended_at: null,
      stdoutBuf,
      stderrBuf,
      child,
    };
    this.jobs.set(jobId, job);

    const donePromise = new Promise((resolve) => {
      child.stdout?.on('data', (chunk) => appendCapped(stdoutBuf, chunk, maxBytes));
      child.stderr?.on('data', (chunk) => appendCapped(stderrBuf, chunk, maxBytes));
      child.on('error', (err) => {
        appendCapped(stderrBuf, Buffer.from(`spawn error: ${err.message}\n`), maxBytes);
        job.status = 'failed';
        job.exit_code = -1;
        job.ended_at = Date.now();
        resolve();
      });
      child.on('close', (code, signal) => {
        if (job.status === 'running') {
          job.status = signal ? 'killed' : 'exited';
        }
        job.exit_code = code;
        job.signal = signal || null;
        job.ended_at = Date.now();
        resolve();
      });
    });

    if (background) {
      return {
        job_id: jobId,
        status: 'running',
        pid: job.pid,
        background: true,
        cwd,
      };
    }

    let timer;
    const timeoutPromise = new Promise((resolve) => {
      timer = setTimeout(() => resolve('timeout'), fgTimeout);
      timer.unref?.();
    });

    const outcome = await Promise.race([donePromise.then(() => 'done'), timeoutPromise]);
    clearTimeout(timer);

    if (outcome === 'timeout') {
      return {
        job_id: jobId,
        status: 'running',
        promoted_to_background: true,
        pid: job.pid,
        duration_ms: Date.now() - startedAt,
        stdout_tail: tailLines(stdoutBuf.text, 60),
        stderr_tail: tailLines(stderrBuf.text, 40),
        truncated: stdoutBuf.truncated || stderrBuf.truncated,
        note: 'Command exceeded foreground timeout and is continuing in the background. Use bash(action="status", job_id="...") to poll.',
      };
    }

    return {
      job_id: jobId,
      status: job.status,
      exit_code: job.exit_code,
      signal: job.signal,
      duration_ms: (job.ended_at || Date.now()) - startedAt,
      stdout: stdoutBuf.text,
      stderr: stderrBuf.text,
      truncated: stdoutBuf.truncated || stderrBuf.truncated,
    };
  }

  getStatus(jobId, lines = 80) {
    const job = this.jobs.get(jobId);
    if (!job) return null;
    const now = job.ended_at || Date.now();
    return {
      job_id: job.job_id,
      status: job.status,
      pid: job.pid,
      exit_code: job.exit_code,
      signal: job.signal,
      duration_ms: now - job.started_at,
      stdout_tail: tailLines(job.stdoutBuf.text, lines),
      stderr_tail: tailLines(job.stderrBuf.text, lines),
      truncated: job.stdoutBuf.truncated || job.stderrBuf.truncated,
    };
  }

  killJob(jobId) {
    const job = this.jobs.get(jobId);
    if (!job) return { found: false };
    if (job.status !== 'running') {
      return { found: true, already_exited: true, status: job.status, exit_code: job.exit_code };
    }
    const sent = killProcessTree(job.child);
    job.status = 'killed';
    return { found: true, killed: sent, job_id: jobId, status: 'killed' };
  }

  killAll() {
    for (const job of this.jobs.values()) {
      if (job.status === 'running') {
        killProcessTree(job.child);
      }
    }
  }
}
