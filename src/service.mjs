import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const SERVICE_ID = 'gem-local';

export function getServiceId() {
  return SERVICE_ID;
}

export function renderSystemdUnit({ nodePath = process.execPath, rootDir, configPath }) {
  const binPath = path.join(rootDir, 'bin', 'gem-local.mjs');
  return `[Unit]
Description=gem-local MCP Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${rootDir}
ExecStart=${nodePath} ${binPath} supervise --config ${configPath}
Restart=always
RestartSec=3
UnsetEnvironment=HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

[Install]
WantedBy=default.target
`;
}

export function renderLaunchdPlist({ nodePath = process.execPath, rootDir, configPath, dataDir }) {
  const label = `com.${SERVICE_ID}`;
  const binPath = path.join(rootDir, 'bin', 'gem-local.mjs');
  const args = [nodePath, binPath, 'supervise', '--config', configPath];
  const escXml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const argLines = args.map((a) => `    <string>${escXml(a)}</string>`).join('\n');
  const outLog = path.join(dataDir, 'service.out.log');
  const errLog = path.join(dataDir, 'service.err.log');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${escXml(label)}</string>
  <key>ProgramArguments</key>
  <array>
${argLines}
  </array>
  <key>WorkingDirectory</key>
  <string>${escXml(rootDir)}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${escXml(outLog)}</string>
  <key>StandardErrorPath</key>
  <string>${escXml(errLog)}</string>
</dict>
</plist>
`;
}

export function renderWindowsStartupVbs({ nodePath = process.execPath, rootDir, configPath }) {
  const binPath = path.join(rootDir, 'bin', 'gem-local.mjs');
  const esc = (s) => String(s).replace(/"/g, '""');
  return `Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "${esc(rootDir)}"
WshShell.Run """${esc(nodePath)}"" ""${esc(binPath)}"" supervise --config ""${esc(configPath)}""", 0, False
`;
}

export function renderWindowsTaskArgs({ nodePath = process.execPath, rootDir, configPath }) {
  const binPath = path.join(rootDir, 'bin', 'gem-local.mjs');
  const cmd = `"${nodePath}" "${binPath}" supervise --config "${configPath}"`;
  return ['/Create', '/F', '/SC', 'ONLOGON', '/RL', 'LIMITED', '/TN', SERVICE_ID, '/TR', cmd];
}

export function getServiceFilePath({ platform = process.platform, outputDir }) {
  if (platform === 'linux') {
    const base = outputDir || path.join(os.homedir(), '.config', 'systemd', 'user');
    return path.join(base, `${SERVICE_ID}.service`);
  }
  if (platform === 'darwin') {
    const base = outputDir || path.join(os.homedir(), 'Library', 'LaunchAgents');
    return path.join(base, `com.${SERVICE_ID}.plist`);
  }
  if (platform === 'win32') {
    const appData = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
    const base = outputDir || path.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup');
    return path.join(base, `${SERVICE_ID}.vbs`);
  }
  throw new Error(`unsupported platform for service install: ${platform}`);
}

export async function installService({
  platform = process.platform,
  nodePath = process.execPath,
  rootDir,
  configPath,
  dataDir,
  outputDir,
  activate = true,
}) {
  const filePath = getServiceFilePath({ platform, outputDir });
  await fs.mkdir(path.dirname(filePath), { recursive: true });

  let content;
  if (platform === 'linux') {
    content = renderSystemdUnit({ nodePath, rootDir, configPath });
  } else if (platform === 'darwin') {
    const resolvedData = dataDir || path.join(rootDir, 'data');
    await fs.mkdir(resolvedData, { recursive: true });
    content = renderLaunchdPlist({ nodePath, rootDir, configPath, dataDir: resolvedData });
  } else if (platform === 'win32') {
    content = renderWindowsStartupVbs({ nodePath, rootDir, configPath });
  } else {
    throw new Error(`unsupported platform: ${platform}`);
  }

  await fs.writeFile(filePath, content, 'utf8');

  let activated = false;
  let activation_note = 'skipped (activate=false)';
  if (activate) {
    try {
      if (platform === 'linux') {
        const unitName = path.basename(filePath);
        await execFileAsync('systemctl', ['--user', 'daemon-reload']);
        await execFileAsync('systemctl', ['--user', 'enable', '--now', unitName]);
        activated = true;
        activation_note = `systemctl --user enable --now ${unitName}`;
      } else if (platform === 'darwin') {
        await execFileAsync('launchctl', ['unload', filePath]).catch(() => {});
        await execFileAsync('launchctl', ['load', '-w', filePath]);
        activated = true;
        activation_note = `launchctl load -w ${filePath}`;
      } else if (platform === 'win32') {
        const args = renderWindowsTaskArgs({ nodePath, rootDir, configPath });
        await execFileAsync('schtasks', args);
        activated = true;
        activation_note = `schtasks ${args.join(' ')}`;
      }
    } catch (err) {
      activation_note = `file written, activation failed: ${err.message}`;
    }
  }

  return {
    ok: true,
    platform,
    service_id: SERVICE_ID,
    file_path: filePath,
    activated,
    activation_note,
  };
}

export async function uninstallService({
  platform = process.platform,
  outputDir,
  activate = true,
}) {
  const filePath = getServiceFilePath({ platform, outputDir });
  let deactivated = false;

  if (activate) {
    try {
      if (platform === 'linux') {
        await execFileAsync('systemctl', ['--user', 'disable', '--now', path.basename(filePath)]).catch(() => {});
        await execFileAsync('systemctl', ['--user', 'daemon-reload']).catch(() => {});
        deactivated = true;
      } else if (platform === 'darwin') {
        await execFileAsync('launchctl', ['unload', '-w', filePath]).catch(() => {});
        deactivated = true;
      } else if (platform === 'win32') {
        await execFileAsync('schtasks', ['/Delete', '/F', '/TN', SERVICE_ID]).catch(() => {});
        deactivated = true;
      }
    } catch {
      // ignore deactivation errors
    }
  }

  let removed = false;
  try {
    await fs.unlink(filePath);
    removed = true;
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  return {
    ok: true,
    platform,
    service_id: SERVICE_ID,
    file_path: filePath,
    removed,
    deactivated,
  };
}

export async function serviceStatus({
  platform = process.platform,
  outputDir,
}) {
  const filePath = getServiceFilePath({ platform, outputDir });
  let installed = false;
  try {
    await fs.access(filePath);
    installed = true;
  } catch {
    installed = false;
  }

  let runtime_status = 'unknown';
  if (platform === 'linux' && installed) {
    try {
      const { stdout } = await execFileAsync('systemctl', ['--user', 'is-active', path.basename(filePath)]);
      runtime_status = stdout.trim();
    } catch (err) {
      runtime_status = (err.stdout || 'inactive').trim();
    }
  } else if (platform === 'darwin' && installed) {
    try {
      const { stdout } = await execFileAsync('launchctl', ['list', `com.${SERVICE_ID}`]);
      runtime_status = stdout.includes('"PID"') ? 'active' : 'loaded';
    } catch {
      runtime_status = 'inactive';
    }
  } else if (platform === 'win32') {
    try {
      await execFileAsync('schtasks', ['/Query', '/TN', SERVICE_ID]);
      runtime_status = 'registered';
    } catch {
      runtime_status = installed ? 'startup-folder' : 'inactive';
    }
  }

  return {
    platform,
    service_id: SERVICE_ID,
    file_path: filePath,
    installed,
    runtime_status,
  };
}
