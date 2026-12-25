import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { formatMissingToolHint } from '../platform-hints.mjs';

const execFileAsync = promisify(execFile);
const MAX_CLIPBOARD_BYTES = 1024 * 1024;

async function commandExists(cmd) {
  const tool = process.platform === 'win32' ? 'where' : 'which';
  try {
    await execFileAsync(tool, [cmd], { timeout: 3000 });
    return true;
  } catch {
    return false;
  }
}

function writeStdin(cmd, args, text) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'ignore', 'pipe'], windowsHide: true });
    let errBuf = '';
    child.stderr?.on('data', (d) => { errBuf += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve();
      else reject(new Error(`${cmd} exited with code ${code}: ${errBuf.trim()}`));
    });
    child.stdin.end(text, 'utf8');
  });
}

async function detectBackend() {
  if (process.platform === 'darwin') {
    return {
      name: 'pbcopy',
      read: async () => (await execFileAsync('pbpaste', [], { maxBuffer: MAX_CLIPBOARD_BYTES * 2 })).stdout,
      write: async (text) => writeStdin('pbcopy', [], text),
    };
  }

  if (process.platform === 'win32') {
    return {
      name: 'powershell',
      read: async () => (await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Get-Clipboard -Raw'], { maxBuffer: MAX_CLIPBOARD_BYTES * 2 })).stdout,
      write: async (text) => writeStdin('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Set-Clipboard -Value ([Console]::In.ReadToEnd())'], text),
    };
  }

  // Linux / POSIX
  if (process.env.WAYLAND_DISPLAY && (await commandExists('wl-paste')) && (await commandExists('wl-copy'))) {
    return {
      name: 'wl-clipboard',
      read: async () => (await execFileAsync('wl-paste', ['--no-newline'], { maxBuffer: MAX_CLIPBOARD_BYTES * 2 })).stdout,
      write: async (text) => writeStdin('wl-copy', [], text),
    };
  }
  if (await commandExists('xclip')) {
    return {
      name: 'xclip',
      read: async () => (await execFileAsync('xclip', ['-selection', 'clipboard', '-o'], { maxBuffer: MAX_CLIPBOARD_BYTES * 2 })).stdout,
      write: async (text) => writeStdin('xclip', ['-selection', 'clipboard', '-i'], text),
    };
  }
  if (await commandExists('xsel')) {
    return {
      name: 'xsel',
      read: async () => (await execFileAsync('xsel', ['--clipboard', '--output'], { maxBuffer: MAX_CLIPBOARD_BYTES * 2 })).stdout,
      write: async (text) => writeStdin('xsel', ['--clipboard', '--input'], text),
    };
  }
  return null;
}

export function createClipboardManager({ backendOverride = null } = {}) {
  let cachedBackend = backendOverride;

  async function getBackend() {
    if (cachedBackend) return cachedBackend;
    cachedBackend = await detectBackend();
    if (!cachedBackend) {
      throw new Error(formatMissingToolHint('clipboard'));
    }
    return cachedBackend;
  }

  async function read() {
    const backend = await getBackend();
    try {
      const text = await backend.read();
      return { backend: backend.name, text, bytes: Buffer.byteLength(text, 'utf8') };
    } catch (err) {
      if (err.code === 'ENOENT') throw new Error(formatMissingToolHint('clipboard'));
      throw err;
    }
  }

  async function write(text) {
    if (typeof text !== 'string') {
      throw new Error('clipboard.text must be a string');
    }
    const bytes = Buffer.byteLength(text, 'utf8');
    if (bytes > MAX_CLIPBOARD_BYTES) {
      throw new Error(`clipboard text exceeds limit (${bytes} > ${MAX_CLIPBOARD_BYTES} bytes)`);
    }
    const backend = await getBackend();
    try {
      await backend.write(text);
    } catch (err) {
      if (err.code === 'ENOENT') throw new Error(formatMissingToolHint('clipboard'));
      throw err;
    }
    return { ok: true, backend: backend.name, bytes };
  }

  return { read, write };
}
