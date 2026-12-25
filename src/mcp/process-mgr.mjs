import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import { promisify } from 'node:util';
import { formatMissingToolHint } from '../platform-hints.mjs';

const execFileAsync = promisify(execFile);
const IS_WIN = process.platform === 'win32';
const IS_LINUX = process.platform === 'linux';

const ALLOWED_SIGNALS = new Set(['SIGTERM', 'SIGKILL', 'SIGINT', 'SIGHUP']);

export async function listProcesses({ filter = '', limit = 100 } = {}) {
  const cap = Math.max(1, Math.min(500, Number(limit) || 100));
  const needle = String(filter || '').toLowerCase();
  let items = [];

  if (IS_WIN) {
    try {
      const { stdout } = await execFileAsync('powershell.exe', [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress',
      ], { timeout: 10_000, maxBuffer: 8 * 1024 * 1024 });
      const parsed = JSON.parse(stdout || '[]');
      const arr = Array.isArray(parsed) ? parsed : [parsed];
      items = arr.map((p) => ({
        pid: Number(p.ProcessId),
        ppid: Number(p.ParentProcessId),
        user: null,
        cpu: null,
        mem: null,
        name: p.Name || '',
        command: p.CommandLine || p.Name || '',
      }));
    } catch {
      const { stdout } = await execFileAsync('tasklist', ['/FO', 'CSV', '/NH'], { timeout: 10_000 });
      items = stdout.trim().split(/\r?\n/).filter(Boolean).map((line) => {
        const cols = line.split('","').map((c) => c.replace(/^"|"$/g, ''));
        return { pid: Number(cols[1]), ppid: null, user: null, cpu: null, mem: null, name: cols[0], command: cols[0] };
      });
    }
  } else {
    const { stdout } = await execFileAsync('ps', ['-eo', 'pid=,ppid=,user=,pcpu=,pmem=,comm=,args='], {
      timeout: 10_000,
      maxBuffer: 8 * 1024 * 1024,
    });
    for (const line of stdout.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const m = trimmed.match(/^(\d+)\s+(\d+)\s+(\S+)\s+([\d.]+)\s+([\d.]+)\s+(\S+)\s*(.*)$/);
      if (!m) continue;
      items.push({
        pid: Number(m[1]),
        ppid: Number(m[2]),
        user: m[3],
        cpu: Number(m[4]),
        mem: Number(m[5]),
        name: m[6],
        command: m[7] || m[6],
      });
    }
  }

  if (needle) {
    items = items.filter((p) =>
      p.name.toLowerCase().includes(needle)
      || p.command.toLowerCase().includes(needle)
      || String(p.pid) === needle,
    );
  }

  const truncated = items.length > cap;
  return { count: Math.min(items.length, cap), total: items.length, truncated, processes: items.slice(0, cap) };
}

function parseSsOutput(stdout) {
  const out = [];
  for (const line of stdout.split('\n').slice(1)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const cols = trimmed.split(/\s+/);
    if (cols.length < 5) continue;
    const proto = cols[0];
    const state = cols[1];
    const localAddr = cols[4];
    const portMatch = localAddr.match(/:(\d+)$/);
    const port = portMatch ? Number(portMatch[1]) : null;
    const procCol = cols.slice(6).join(' ');
    const pidMatch = procCol.match(/pid=(\d+)/);
    const nameMatch = procCol.match(/\("([^"]+)"/);
    out.push({
      proto,
      local_address: localAddr,
      port,
      state,
      pid: pidMatch ? Number(pidMatch[1]) : null,
      process: nameMatch ? nameMatch[1] : null,
    });
  }
  return out;
}

function parseLsofOutput(stdout) {
  const out = [];
  for (const line of stdout.split('\n').slice(1)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 9) continue;
    const nameField = cols[8];
    const portMatch = nameField.match(/:(\d+)(?:\s|$|\()/);
    out.push({
      proto: cols[7] || 'tcp',
      local_address: nameField,
      port: portMatch ? Number(portMatch[1]) : null,
      state: cols[9] ? cols[9].replace(/[()]/g, '') : '',
      pid: Number(cols[1]) || null,
      process: cols[0] || null,
    });
  }
  return out;
}

function parseNetstatWinOutput(stdout) {
  const out = [];
  for (const line of stdout.split(/\r?\n/)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4 || (cols[0] !== 'TCP' && cols[0] !== 'UDP')) continue;
    const proto = cols[0].toLowerCase();
    const localAddr = cols[1];
    const portMatch = localAddr.match(/:(\d+)$/);
    const state = proto === 'tcp' ? cols[3] : 'LISTEN';
    const pid = Number(cols[proto === 'tcp' ? 4 : 3]) || null;
    out.push({
      proto,
      local_address: localAddr,
      port: portMatch ? Number(portMatch[1]) : null,
      state,
      pid,
      process: null,
    });
  }
  return out;
}

export async function listPorts({ port = null, filter = '', limit = 100 } = {}) {
  const cap = Math.max(1, Math.min(500, Number(limit) || 100));
  let entries = [];

  if (IS_WIN) {
    try {
      const { stdout } = await execFileAsync('netstat', ['-ano'], { timeout: 10_000, maxBuffer: 4 * 1024 * 1024 });
      entries = parseNetstatWinOutput(stdout);
    } catch (err) {
      if (err.code === 'ENOENT') throw new Error(formatMissingToolHint('ports'));
      throw err;
    }
  } else if (IS_LINUX) {
    try {
      const { stdout } = await execFileAsync('ss', ['-tulnp'], { timeout: 10_000, maxBuffer: 4 * 1024 * 1024 });
      entries = parseSsOutput(stdout);
    } catch {
      try {
        const { stdout } = await execFileAsync('lsof', ['-i', '-P', '-n'], { timeout: 10_000, maxBuffer: 4 * 1024 * 1024 });
        entries = parseLsofOutput(stdout);
      } catch (err) {
        if (err.code === 'ENOENT') throw new Error(formatMissingToolHint('ports'));
        throw err;
      }
    }
  } else {
    try {
      const { stdout } = await execFileAsync('lsof', ['-i', '-P', '-n'], { timeout: 10_000, maxBuffer: 4 * 1024 * 1024 });
      entries = parseLsofOutput(stdout);
    } catch (err) {
      if (err.code === 'ENOENT') throw new Error(formatMissingToolHint('ports'));
      throw err;
    }
  }

  if (port !== null && port !== undefined && Number.isInteger(Number(port))) {
    const p = Number(port);
    entries = entries.filter((e) => e.port === p);
  }
  if (filter) {
    const needle = String(filter).toLowerCase();
    entries = entries.filter((e) =>
      String(e.process || '').toLowerCase().includes(needle)
      || String(e.local_address || '').toLowerCase().includes(needle)
      || String(e.pid || '') === needle,
    );
  }

  return { count: Math.min(entries.length, cap), total: entries.length, truncated: entries.length > cap, ports: entries.slice(0, cap) };
}

export async function getProcessOwner(pid) {
  if (IS_WIN) {
    const { stdout } = await execFileAsync('powershell.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `(Get-CimInstance Win32_Process -Filter "ProcessId=${pid}" | Invoke-CimMethod -MethodName GetOwner).User`,
    ], { timeout: 8000 });
    return { user: stdout.trim() || null, uid: null };
  }
  if (IS_LINUX) {
    try {
      const status = await fs.readFile(`/proc/${pid}/status`, 'utf8');
      const m = status.match(/^Uid:\s+(\d+)/m);
      if (m) return { uid: Number(m[1]), user: null };
    } catch (err) {
      if (err.code === 'ENOENT') throw new Error(`process ${pid} not found`);
    }
  }
  const { stdout } = await execFileAsync('ps', ['-o', 'uid=', '-p', String(pid)], { timeout: 5000 });
  const raw = stdout.trim();
  if (!raw) throw new Error(`process ${pid} not found`);
  return { uid: Number(raw), user: null };
}

/**
 * Kills a process strictly owned by the current OS user.
 * Rejects PID <= 1, self PID, parent PID, and any foreign-user process.
 */
export async function killUserProcess({ pid, signal = 'SIGTERM', ownerLookupFn = getProcessOwner, killFn = null }) {
  const numPid = Number(pid);
  if (!Number.isInteger(numPid) || numPid <= 1) {
    throw new Error(`refusing to kill invalid or system PID: ${pid}`);
  }
  if (numPid === process.pid || numPid === process.ppid) {
    throw new Error(`refusing to kill gem-local itself or its parent PID: ${numPid}`);
  }
  const sig = String(signal || 'SIGTERM').toUpperCase();
  if (!ALLOWED_SIGNALS.has(sig)) {
    throw new Error(`unsupported signal: ${sig}`);
  }

  const owner = await ownerLookupFn(numPid);
  if (IS_WIN) {
    const me = os.userInfo().username.toLowerCase();
    if (!owner.user || owner.user.toLowerCase() !== me) {
      throw new Error(`access denied: cannot kill process ${numPid} owned by "${owner.user || 'unknown'}" (current user: "${me}")`);
    }
    if (killFn) {
      killFn(numPid, sig);
    } else {
      const args = ['/PID', String(numPid)];
      if (sig === 'SIGKILL') args.push('/F');
      await execFileAsync('taskkill', args, { timeout: 8000 });
    }
  } else {
    const myUid = process.getuid();
    if (owner.uid === null || owner.uid === undefined || owner.uid !== myUid) {
      throw new Error(`access denied: cannot kill process ${numPid} owned by uid=${owner.uid} (current uid=${myUid})`);
    }
    if (killFn) {
      killFn(numPid, sig);
    } else {
      process.kill(numPid, sig);
    }
  }

  return { ok: true, pid: numPid, signal: sig };
}
