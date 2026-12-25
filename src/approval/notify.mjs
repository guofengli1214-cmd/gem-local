import { spawn } from 'node:child_process';
import readline from 'node:readline';

function spawnSilent(cmd, args) {
  try {
    const child = spawn(cmd, args, {
      stdio: 'ignore',
      detached: true,
      windowsHide: true,
    });
    child.on('error', () => {});
    child.unref();
  } catch {
    // Desktop notifications are strictly optional; never throw
  }
}

/**
 * Cross-platform optional desktop notification.
 * Linux: notify-send | macOS: osascript | Windows: PowerShell balloon notification.
 */
export function sendDesktopNotification(title, body) {
  const safeTitle = String(title || 'gem-local').slice(0, 80);
  const safeBody = String(body || 'Approval required').slice(0, 200);

  if (process.platform === 'linux') {
    if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) return;
    spawnSilent('notify-send', ['--app-name=gem-local', safeTitle, safeBody]);
    return;
  }

  if (process.platform === 'darwin') {
    const esc = (s) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    spawnSilent('osascript', ['-e', `display notification "${esc(safeBody)}" with title "${esc(safeTitle)}"`]);
    return;
  }

  if (process.platform === 'win32') {
    const esc = (s) => s.replace(/'/g, "''");
    const ps = [
      'Add-Type -AssemblyName System.Windows.Forms;',
      '$n = New-Object System.Windows.Forms.NotifyIcon;',
      '$n.Icon = [System.Drawing.SystemIcons]::Information;',
      '$n.Visible = $true;',
      `$n.ShowBalloonTip(5000, '${esc(safeTitle)}', '${esc(safeBody)}', 'Info');`,
      'Start-Sleep -Seconds 5; $n.Dispose()',
    ].join(' ');
    spawnSilent('powershell.exe', ['-NoProfile', '-WindowStyle', 'Hidden', '-Command', ps]);
  }
}

/**
 * Cross-platform terminal approver using node:readline.
 * Silently no-ops if stdin/stdout is not a TTY.
 */
export function createTtyApprover(manager) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    return { close() {} };
  }

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  const off = manager.onEvent((type, payload) => {
    if (type !== 'pending_added') return;
    const riskTag = payload.risk_level === 'high_risk' ? ' [HIGH RISK]' : '';
    process.stdout.write(`\n[APPROVAL ${payload.id}]${riskTag} ${payload.title}\n`);
    if (payload.summary) process.stdout.write(`  ${payload.summary}\n`);
    if (payload.risk_reasons?.length) {
      process.stdout.write(`  Risks: ${payload.risk_reasons.join('; ')}\n`);
    }
    process.stdout.write(`  Reply "${payload.id} y" to approve, "${payload.id} n" to deny (or bare y/n for latest), timeout ${payload.timeout_sec}s: `);
  });

  rl.on('line', (line) => {
    const trimmed = line.trim().toLowerCase();
    if (!trimmed) return;
    const parts = trimmed.split(/\s+/);
    if (parts.length === 1 && (parts[0] === 'y' || parts[0] === 'yes' || parts[0] === 'n' || parts[0] === 'no')) {
      const pending = manager.listPending();
      if (pending.length === 0) return;
      const target = pending[pending.length - 1];
      const ok = parts[0].startsWith('y');
      manager.decide(target.id, ok, 'tty');
      process.stdout.write(`  -> ${target.id} ${ok ? 'APPROVED' : 'DENIED'} (tty)\n`);
      return;
    }
    if (parts.length === 2 && (parts[1] === 'y' || parts[1] === 'yes' || parts[1] === 'n' || parts[1] === 'no')) {
      const [id, ans] = parts;
      const ok = ans.startsWith('y');
      const handled = manager.decide(id, ok, 'tty');
      if (handled) {
        process.stdout.write(`  -> ${id} ${ok ? 'APPROVED' : 'DENIED'} (tty)\n`);
      }
    }
  });

  return {
    close() {
      off();
      rl.close();
    },
  };
}
