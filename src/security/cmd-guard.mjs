import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const IS_WIN = process.platform === 'win32';

export const FORBIDDEN_PREFIXES = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ash',
  'ksh',
  'csh',
  'tcsh',
  'fish',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
  'pwsh.exe',
  'wscript',
  'cscript',
  'mshta',
  'node',
  'node.exe',
  'deno',
  'bun',
  'python',
  'python.exe',
  'python3',
  'python3.exe',
  'py',
  'perl',
  'ruby',
  'php',
  'lua',
  'awk',
  'gawk',
  'sed',
  'env',
  'xargs',
  'eval',
  'exec',
  'source',
  '.',
  'sudo',
  'su',
  'pkexec',
  'doas',
  'runas',
  'rm',
  'del',
  'erase',
  'rmdir',
  'rd',
  'remove-item',
  'ri',
  'unlink',
  'shred',
  'dd',
  'mkfs',
  'format',
  'diskpart',
  'chmod',
  'chown',
  'chgrp',
  'icacls',
  'takeown',
  'set-acl',
  'kill',
  'pkill',
  'killall',
  'taskkill',
  'stop-process',
  'curl',
  'wget',
  'iwr',
  'invoke-webrequest',
  'invoke-restmethod',
  'iex',
  'invoke-expression',
  'nc',
  'ncat',
  'ssh',
  'scp',
  'rsync',
  'shutdown',
  'reboot',
  'poweroff',
  'halt',
  'systemctl',
  'crontab',
  'schtasks',
  'reg',
]);

const HARD_DENY_PATTERNS = [
  // Fork bombs
  { re: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/, reason: 'fork bomb detected' },
  { re: /%0\s*\|\s*%0/, reason: 'Windows fork bomb detected' },
  // Remote download piped directly into shell/interpreter
  {
    re: /\b(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[\s\S]*\|[\s\S]*\b(sh|bash|zsh|dash|ksh|fish|python3?|node|perl|ruby|php|pwsh|powershell|iex|invoke-expression|cmd)\b/i,
    reason: 'remote script piped to interpreter',
  },
  // Disk / partition formatting / raw device writes
  { re: /(^|[\s;&|])(mkfs(\.\w+)?|mke2fs|fdisk|parted|sfdisk|gdisk|wipefs|diskpart|bcdedit|format-volume|clear-disk)(\s|$)/i, reason: 'disk formatting or partitioning command' },
  { re: /(^|[\s;&|])format\s+[a-z]:/i, reason: 'Windows drive format command' },
  { re: /\bdd\b[\s\S]*\bof=\/dev\//i, reason: 'dd writing to raw device' },
  { re: /\bshred\b[\s\S]*\/dev\//i, reason: 'shred targeting raw device' },
  // Privilege escalation
  { re: /(^|[\s;&|(`])(sudo|pkexec|doas|runas)(\s|$)/i, reason: 'privilege escalation command' },
  { re: /(^|[\s;&|(`])su(\s|$)/i, reason: 'user switching command (su)' },
  // Power / critical system services
  { re: /(^|[\s;&|(`])(shutdown|reboot|poweroff|halt)(\s|$)/i, reason: 'system power command' },
  { re: /(^|[\s;&|(`])init\s+[06](\s|$)/i, reason: 'system halt/reboot runlevel command' },
  { re: /\bsystemctl\b[\s\S]*\b(stop|disable|mask|reboot|poweroff|halt|rescue|emergency)\b/i, reason: 'destructive systemctl command' },
  { re: /\breg\s+(delete|add)\b[\s\S]*\b(hklm|hkey_local_machine)\b/i, reason: 'Windows HKLM registry modification' },
  // Critical system files & credential stores
  { re: /\/etc\/(passwd|shadow|sudoers|sudoers\.d|fstab|ssh|gshadow)(\/|\s|$|["';&|])/i, reason: 'access to critical system config' },
  { re: /(^|[\s/\\'"=])(\.ssh|authorized_keys|id_rsa|id_ed25519)(\/|\\|\s|$|["';&|])/i, reason: 'access to SSH credentials' },
  { re: /c:\\windows\\system32/i, reason: 'access to Windows System32' },
  // Destructive recursive delete (POSIX)
  { re: /--no-preserve-root/i, reason: 'rm --no-preserve-root is forbidden' },
  {
    re: /\brm\b[^\n;&|]*\s-[a-z]*r[a-z]*[^\n;&|]*\s+(\/|\/\*|~\/?|~\/?\*|\$home\/?|\$\{home\}\/?|\.|(\.\.)|\/(etc|usr|bin|sbin|lib|lib64|var|boot|dev|proc|sys|home|root|opt|mnt|media)(\/|\*|\s|$))/i,
    reason: 'destructive recursive rm targeting root/home/system path',
  },
  // Destructive recursive delete (Windows)
  {
    re: /\b(rmdir|rd)\b[^\n;&|]*\/s[^\n;&|]*\s+([a-z]:\\?\s*$|[a-z]:\\(windows|users|program files)(\\|\s|$)|%userprofile%|~|\.)/i,
    reason: 'destructive recursive rmdir targeting system/root/home path',
  },
  {
    re: /\bdel\b[^\n;&|]*\/[fs][^\n;&|]*\/[fs][^\n;&|]*\s+([a-z]:\\|c:\\windows|%userprofile%|~)/i,
    reason: 'destructive Windows del targeting system/root/home path',
  },
  {
    re: /\bremove-item\b[^\n;&|]*-recurse[^\n;&|]*\s+([a-z]:\\(\s|$|\*)|c:\\windows|c:\\users|\$env:userprofile|~|\.)/i,
    reason: 'destructive PowerShell Remove-Item targeting system/root/home path',
  },
];

const HIGH_RISK_PATTERNS = [
  // Any deletion command
  { re: /(^|[\s;&|(`])(rm|unlink|shred|rmdir|rd|del|erase|remove-item|ri)(\s|$)/i, reason: 'file or directory deletion command' },
  // Permission / ownership changes
  { re: /(^|[\s;&|(`])(chmod|chown|chgrp|chattr|icacls|takeown|set-acl)(\s|$)/i, reason: 'permission or ownership change' },
  // Destructive git operations
  { re: /\bgit\s+push\b[^\n;&|]*(--force(-with-lease)?|\s-f(\s|$))/i, reason: 'git force push' },
  { re: /\bgit\s+reset\b[^\n;&|]*--hard/i, reason: 'git reset --hard' },
  { re: /\bgit\s+clean\b[^\n;&|]*-[a-z]*f/i, reason: 'git clean -f' },
  { re: /\bgit\s+branch\b[^\n;&|]*\s-[dDmMcC](\s|$)/i, reason: 'git branch delete/rename/copy' },
  // Process killing
  { re: /(^|[\s;&|(`])(kill|pkill|killall|taskkill|stop-process)(\s|$)/i, reason: 'process termination command' },
  // find with exec/delete/write actions
  { re: /\bfind\b[^\n;&|]*\s-(exec|execdir|ok|okdir|delete|fprint|fprint0|fprintf|fls)(\s|$)/i, reason: 'find with exec/delete/write action' },
  // Dynamic eval / obfuscation / inline script execution
  { re: /(^|[\s;&|(`])(eval|exec|iex|invoke-expression)(\s|$)/i, reason: 'dynamic code evaluation' },
  { re: /\bbase64\b[^\n;&|]*(\s-d|\s--decode)(\s|$)/i, reason: 'base64 decoding' },
  { re: /frombase64string/i, reason: 'PowerShell base64 decoding' },
  { re: /\b(python3?|node|perl|ruby|php)(\.exe)?\b[^\n;&|]*\s-(c|e|r)(\s|$)/i, reason: 'inline script execution' },
  // Network commands
  { re: /(^|[\s;&|(`])(curl|wget|nc|ncat|netcat|ssh|scp|sftp|rsync|invoke-webrequest|invoke-restmethod|iwr|irm)(\s|$)/i, reason: 'network transfer or remote shell command' },
  // Package / service / scheduler managers
  { re: /(^|[\s;&|(`])(apt|apt-get|yum|dnf|pacman|brew|winget|choco|systemctl|service|crontab|schtasks)(\s|$)/i, reason: 'package, service, or scheduler command' },
  { re: /\b(npm|pnpm|yarn)\s+(install|i|add|uninstall|remove|update)\b/i, reason: 'Node package manager mutation' },
  { re: /\bpip3?\s+(install|uninstall)\b/i, reason: 'Python package manager mutation' },
  // Sensitive system/user paths
  { re: /(^|[\s'"=])\/(etc|usr|var|sys|proc|dev|boot|root)(\/|\s|$|["';&|])/i, reason: 'references system path' },
  { re: /c:\\(windows|program files|program files \(x86\))(\\|\s|$|["';&|])/i, reason: 'references Windows system path' },
  { re: /(^|[\s'"=/\\])(\.ssh|\.aws|\.gnupg|\.config)(\/|\\|\s|$|["';&|])/i, reason: 'references sensitive user config directory' },
];

/**
 * Quote-aware tokenizer for simple single commands.
 * Returns null when quotes are unmatched or escape is dangling.
 */
export function tokenizeSimpleCommand(command) {
  if (typeof command !== 'string') return null;
  const tokens = [];
  let current = '';
  let quote = null;
  let tokenStarted = false;

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
      } else if (ch === '\\' && i + 1 < command.length) {
        const next = command[i + 1];
        if (next === '"' || next === '\\' || next === '$' || next === '`') {
          current += next;
          i += 1;
        } else {
          current += ch;
        }
      } else {
        current += ch;
      }
      continue;
    }
    // Unquoted context
    if (ch === "'" || ch === '"') {
      quote = ch;
      tokenStarted = true;
    } else if (/\s/.test(ch)) {
      if (tokenStarted) {
        tokens.push(current);
        current = '';
        tokenStarted = false;
      }
    } else if (ch === '\\' && !IS_WIN) {
      if (i + 1 >= command.length) return null;
      current += command[i + 1];
      tokenStarted = true;
      i += 1;
    } else {
      current += ch;
      tokenStarted = true;
    }
  }

  if (quote !== null) return null;
  if (tokenStarted) tokens.push(current);
  return tokens;
}

/**
 * Detects shell chaining, redirection, command substitution, pipelines, or newlines.
 * Any command returning true here MUST go through manual human approval.
 */
export function hasShellMetacharacters(command) {
  if (typeof command !== 'string') return true;
  if (/[\n\r\0]/.test(command)) return true;
  if (command.includes('`')) return true;
  if (/\$\(|>\(|<\(/.test(command)) return true;
  if (/&&|\|\||>>|<<|[;|<>]/.test(command)) return true;
  // Standalone & (backgrounding / cmd chaining)
  if (/&/.test(command)) return true;
  return false;
}

/**
 * Detects variable or home-directory expansions that could hide targets from static matching.
 */
export function hasDynamicExpansion(command) {
  if (typeof command !== 'string') return true;
  if (/\$[A-Za-z_{]/.test(command)) return true;
  if (/%[A-Za-z_][A-Za-z0-9_]*%/.test(command)) return true;
  if (/(^|\s)~([/\\]|$)/.test(command)) return true;
  return false;
}

/**
 * Returns true if a trust command prefix is forbidden (empty, wildcard, or bare shell/interpreter/high-risk tool).
 */
export function isForbiddenPrefix(prefix) {
  if (typeof prefix !== 'string') return true;
  const trimmed = prefix.trim();
  if (!trimmed) return true;
  if (/[*?;|&<>`\n\r$]/.test(trimmed)) return true;
  const tokens = tokenizeSimpleCommand(trimmed);
  if (!tokens || tokens.length === 0) return true;

  const firstRaw = tokens[0];
  const base = path.basename(firstRaw.replace(/\\/g, '/')).toLowerCase();
  // Block single-token bare shells, interpreters, or dangerous commands
  if (FORBIDDEN_PREFIXES.has(base)) return true;
  // Block bare path prefixes like "/bin/bash" or "C:\Windows\System32\cmd.exe"
  if (base === 'env' || base === 'command' || base === 'builtin' || base === 'time' || base === 'nice') return true;
  return false;
}

/**
 * Normalizes a prefix into comparable tokens for token-boundary matching.
 */
export function matchCommandPrefix(commandTokens, prefix) {
  if (!Array.isArray(commandTokens) || commandTokens.length === 0) return false;
  const prefixTokens = tokenizeSimpleCommand(String(prefix || '').trim());
  if (!prefixTokens || prefixTokens.length === 0) return false;
  if (commandTokens.length < prefixTokens.length) return false;

  for (let i = 0; i < prefixTokens.length; i += 1) {
    const cmdTok = i === 0 ? commandTokens[i].toLowerCase() : commandTokens[i];
    const prefTok = i === 0 ? prefixTokens[i].toLowerCase() : prefixTokens[i];
    if (i === 0 && (cmdTok === prefTok || path.basename(cmdTok.replace(/\\/g, '/')) === prefTok)) {
      continue;
    }
    if (cmdTok !== prefTok) return false;
  }
  return true;
}

/**
 * Checks whether a command references gem-local's own config/data files.
 */
function touchesSelfProtected(command, config) {
  if (!config) return false;
  const lower = command.toLowerCase();
  const candidates = [];
  if (config.configPath) {
    candidates.push(config.configPath.toLowerCase());
    candidates.push(path.basename(config.configPath).toLowerCase());
  }
  if (config.dataDir) {
    candidates.push(config.dataDir.toLowerCase());
  }
  candidates.push('oauth-store.json', 'pairing.json', 'audit.jsonl', 'cron-jobs.json');

  for (const c of candidates) {
    if (!c) continue;
    if (c === 'config.json') {
      if (/(^|[\s/\\'"=])config\.json([\s/\\'"&|;]|$)/i.test(command)) return true;
      continue;
    }
    if (lower.includes(c)) return true;
  }
  return false;
}

/**
 * Evaluates a command string and returns its risk level and trust-rule eligibility.
 * level: 'deny' | 'high_risk' | 'normal'
 */
export function evaluateCommand(command, config) {
  if (typeof command !== 'string' || !command.trim()) {
    return {
      level: 'deny',
      reasons: ['empty command'],
      hasShellMeta: false,
      eligibleForTrustRule: false,
      tokens: null,
    };
  }

  const trimmed = command.trim();
  const reasons = [];

  if (touchesSelfProtected(trimmed, config)) {
    return {
      level: 'deny',
      reasons: ['command references protected gem-local config or data files'],
      hasShellMeta: hasShellMetacharacters(trimmed),
      eligibleForTrustRule: false,
      tokens: tokenizeSimpleCommand(trimmed),
    };
  }

  for (const rule of HARD_DENY_PATTERNS) {
    if (rule.re.test(trimmed)) {
      reasons.push(rule.reason);
    }
  }
  if (reasons.length > 0) {
    return {
      level: 'deny',
      reasons,
      hasShellMeta: hasShellMetacharacters(trimmed),
      eligibleForTrustRule: false,
      tokens: tokenizeSimpleCommand(trimmed),
    };
  }

  for (const rule of HIGH_RISK_PATTERNS) {
    if (rule.re.test(trimmed)) {
      reasons.push(rule.reason);
    }
  }

  const hasShellMeta = hasShellMetacharacters(trimmed);
  const dynamicExp = hasDynamicExpansion(trimmed);
  const tokens = tokenizeSimpleCommand(trimmed);

  // Also check if command token is a bare dangerous executable without spaces
  if (tokens && tokens.length > 0) {
    const bin = path.basename(tokens[0].replace(/\\/g, '/')).toLowerCase();
    if (['rm', 'del', 'erase', 'rmdir', 'rd', 'remove-item', 'chmod', 'chown', 'kill', 'pkill', 'taskkill'].includes(bin)) {
      if (!reasons.some((r) => r.includes('deletion') || r.includes('permission') || r.includes('termination'))) {
        reasons.push(`high-risk executable: ${bin}`);
      }
    }
  }

  const level = reasons.length > 0 ? 'high_risk' : 'normal';
  const eligibleForTrustRule = level === 'normal' && !hasShellMeta && !dynamicExp && tokens !== null;

  return {
    level,
    reasons,
    hasShellMeta,
    hasDynamicExpansion: dynamicExp,
    eligibleForTrustRule,
    tokens,
  };
}
