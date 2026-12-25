import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { formatMissingToolHint } from './platform-hints.mjs';
import { evaluateCommand } from './security/cmd-guard.mjs';

const execFileAsync = promisify(execFile);

async function defaultHttpProbe(url, timeoutMs = 5000) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
    return res.ok;
  } catch {
    return false;
  }
}

export class ProcessSupervisor {
  constructor({
    command = process.execPath,
    args = [],
    cwd,
    config,
    audit = null,
    logger = null,
    spawnFn = spawn,
    probeLocalFn = null,
  }) {
    this.command = command;
    this.args = args;
    this.cwd = cwd;
    this.config = config;
    this.audit = audit;
    this.logger = typeof logger === 'function' ? logger : (msg) => console.log(`${new Date().toISOString()} ${msg}`);
    this.spawnFn = spawnFn;
    this.probeLocalFn = probeLocalFn || (() => defaultHttpProbe(`http://${config.mcp_host}:${config.mcp_port}/healthz`, 4000));

    this.child = null;
    this.stopping = false;
    this.restarts = 0;
    this.currentDelay = config.supervisor.restart_delay_ms;
    this.lastStartAt = 0;
    this.consecutiveHealthFailures = 0;
    this._restartTimer = null;
    this._healthTimer = null;
  }

  start() {
    this.stopping = false;
    this._spawnChild();
    const interval = this.config.supervisor.health_interval_ms;
    this._healthTimer = setInterval(() => {
      this.checkHealth().catch(() => {});
    }, interval);
    this._healthTimer.unref?.();
  }

  _spawnChild() {
    if (this.stopping) return;
    this.lastStartAt = Date.now();
    this.consecutiveHealthFailures = 0;
    const env = { ...process.env };
    delete env.HTTP_PROXY;
    delete env.HTTPS_PROXY;
    delete env.ALL_PROXY;
    delete env.http_proxy;
    delete env.https_proxy;
    delete env.all_proxy;

    const child = this.spawnFn(this.command, this.args, {
      cwd: this.cwd,
      env,
      stdio: 'inherit',
      windowsHide: true,
    });
    this.child = child;
    this.logger(`[supervisor] started child pid=${child.pid ?? 'unknown'} restarts=${this.restarts}`);

    child.once('exit', (code, signal) => {
      if (this.child === child) this.child = null;
      if (this.stopping) return;

      const uptime = Date.now() - this.lastStartAt;
      if (uptime >= this.config.supervisor.stable_reset_ms) {
        this.currentDelay = this.config.supervisor.restart_delay_ms;
      }

      const delay = this.currentDelay;
      this.currentDelay = Math.min(this.config.supervisor.max_restart_delay_ms, delay * 2);
      this.restarts += 1;
      this.logger(`[supervisor] child exited (code=${code}, signal=${signal}); restarting in ${delay}ms`);
      this.audit?.log({
        event: 'supervisor_restart',
        decision: 'auto_allowed',
        approver_channel: 'supervisor',
        params_summary: { code, signal, delay_ms: delay, restarts: this.restarts, uptime_ms: uptime },
      });

      this._restartTimer = setTimeout(() => {
        this._restartTimer = null;
        this._spawnChild();
      }, delay);
      this._restartTimer.unref?.();
    });
  }

  async checkHealth() {
    if (this.stopping || !this.child) return true;
    const ok = await this.probeLocalFn();
    if (ok) {
      this.consecutiveHealthFailures = 0;
      return true;
    }
    this.consecutiveHealthFailures += 1;
    this.logger(`[supervisor] local health check failed (${this.consecutiveHealthFailures}/${this.config.supervisor.health_failure_threshold})`);
    if (this.consecutiveHealthFailures >= this.config.supervisor.health_failure_threshold) {
      this.consecutiveHealthFailures = 0;
      this.logger('[supervisor] restarting unresponsive child');
      try {
        this.child.kill('SIGTERM');
      } catch {
        // ignore
      }
      return false;
    }
    return false;
  }

  async stop() {
    this.stopping = true;
    if (this._healthTimer) {
      clearInterval(this._healthTimer);
      this._healthTimer = null;
    }
    if (this._restartTimer) {
      clearTimeout(this._restartTimer);
      this._restartTimer = null;
    }
    const child = this.child;
    if (child && child.exitCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          resolve();
        }, 3000);
        timer.unref?.();
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
        try {
          child.kill('SIGTERM');
        } catch {
          clearTimeout(timer);
          resolve();
        }
      });
    }
    this.child = null;
  }
}

export class TunnelWatchdog {
  constructor({
    config,
    audit = null,
    logger = null,
    probeLocalFn = null,
    probeTunnelFn = null,
    recoverFn = null,
  }) {
    this.config = config;
    this.audit = audit;
    this.logger = typeof logger === 'function' ? logger : (msg) => console.log(`${new Date().toISOString()} ${msg}`);
    this.probeLocalFn = probeLocalFn || (() => defaultHttpProbe(`http://${config.mcp_host}:${config.mcp_port}/healthz`, 4000));
    const healthUrl = config.tunnel.health_url || `${config.public_url}/healthz`;
    this.probeTunnelFn = probeTunnelFn || (() => defaultHttpProbe(healthUrl, 6000));
    this.recoverFn = recoverFn || (() => this._defaultRecover());

    this.consecutiveFailures = 0;
    this.recoveryCount = 0;
    this._timer = null;
  }

  start() {
    if (!this.config.tunnel.enabled) return;
    this._timer = setInterval(() => {
      this.checkOnce().catch(() => {});
    }, this.config.tunnel.check_interval_ms);
    this._timer.unref?.();
    this.logger(`[tunnel-watchdog] monitoring ${this.config.tunnel.health_url || `${this.config.public_url}/healthz`}`);
  }

  async _defaultRecover() {
    const t = this.config.tunnel;
    if (!t.type || t.type === 'none') {
      return 'skipped (tunnel.type is none)';
    }

    if (t.recover_command) {
      const check = evaluateCommand(t.recover_command, this.config);
      if (check.level === 'deny') {
        throw new Error(`tunnel recover_command blocked by safety policy: ${check.reasons.join('; ')}`);
      }
      const shell = process.platform === 'win32' ? 'powershell.exe' : 'bash';
      const args = process.platform === 'win32'
        ? ['-NoProfile', '-NonInteractive', '-Command', t.recover_command]
        : ['-c', t.recover_command];
      try {
        await execFileAsync(shell, args, { timeout: 25000 });
      } catch (err) {
        if (err.code === 'ENOENT') {
          throw new Error(formatMissingToolHint(t.type));
        }
        throw err;
      }
      return t.recover_command;
    }

    if (t.type === 'tailscale_funnel') {
      const args = ['funnel', '--bg'];
      if (Number.isInteger(t.https_port) && t.https_port > 0) {
        args.push(`--https=${t.https_port}`);
      }
      args.push(String(this.config.mcp_port));
      try {
        await execFileAsync('tailscale', args, { timeout: 20000 });
      } catch (err) {
        if (err.code === 'ENOENT') {
          throw new Error(formatMissingToolHint('tailscale_funnel'));
        }
        throw err;
      }
      return `tailscale ${args.join(' ')}`;
    }

    if (t.type === 'cloudflare_tunnel' || t.type === 'ngrok') {
      throw new Error(
        `tunnel "${t.type}" requires a configured "tunnel.recover_command" for automatic restart.\n${formatMissingToolHint(t.type)}`,
      );
    }

    throw new Error(`unsupported tunnel type: ${t.type}`);
  }

  async checkOnce() {
    if (!this.config.tunnel.enabled || this.config.tunnel.type === 'none') {
      return { ok: true, skipped: true };
    }
    const localOk = await this.probeLocalFn();
    if (!localOk) {
      // Wait for ProcessSupervisor to recover local server before touching tunnel
      return { ok: false, reason: 'local_down' };
    }
    const tunnelOk = await this.probeTunnelFn();
    if (tunnelOk) {
      this.consecutiveFailures = 0;
      return { ok: true };
    }

    this.consecutiveFailures += 1;
    this.logger(`[tunnel-watchdog] tunnel probe failed (${this.consecutiveFailures}/${this.config.tunnel.failure_threshold})`);
    if (this.consecutiveFailures < this.config.tunnel.failure_threshold) {
      return { ok: false, failures: this.consecutiveFailures };
    }

    this.consecutiveFailures = 0;
    this.recoveryCount += 1;
    try {
      const detail = await this.recoverFn();
      this.logger(`[tunnel-watchdog] recovery succeeded: ${detail || 'ok'}`);
      await this.audit?.log({
        event: 'tunnel_recover',
        decision: 'approved',
        approver_channel: 'watchdog',
        params_summary: { type: this.config.tunnel.type, recovery_count: this.recoveryCount, detail },
      });
      return { ok: false, recovered: true };
    } catch (err) {
      this.logger(`[tunnel-watchdog] recovery failed: ${err.message}`);
      await this.audit?.log({
        event: 'tunnel_recover',
        decision: 'denied_policy',
        approver_channel: 'watchdog',
        error: err.message,
      });
      return { ok: false, recovered: false, error: err.message };
    }
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}
