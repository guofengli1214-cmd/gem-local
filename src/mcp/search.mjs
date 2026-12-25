import fs from 'node:fs/promises';
import path from 'node:path';
import { isSelfProtected, isSubPath, realpathSafe, resolveExistingPath } from '../security/path-guard.mjs';

const DEFAULT_SKIP_DIRS = new Set(['.git', 'node_modules']);
const MAX_GREP_FILE_BYTES = 2 * 1024 * 1024;
const MAX_RESULTS_CAP = 500;

/**
 * Converts a cross-platform glob pattern (*, **, ?, {a,b}) into a RegExp.
 */
export function globToRegExp(pattern) {
  const norm = String(pattern || '').replace(/\\/g, '/');
  let re = '';
  let i = 0;
  let inBrace = false;

  while (i < norm.length) {
    const ch = norm[i];
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        if (norm[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 3;
        } else {
          re += '.*';
          i += 2;
        }
      } else {
        re += '[^/]*';
        i += 1;
      }
      continue;
    }
    if (ch === '?') {
      re += '[^/]';
      i += 1;
      continue;
    }
    if (ch === '{') {
      inBrace = true;
      re += '(?:';
      i += 1;
      continue;
    }
    if (ch === '}' && inBrace) {
      inBrace = false;
      re += ')';
      i += 1;
      continue;
    }
    if (ch === ',' && inBrace) {
      re += '|';
      i += 1;
      continue;
    }
    if (/[.+^$()[\]|\\]/.test(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
    i += 1;
  }

  // Patterns without '/' match either basename or full relative path
  const flags = process.platform === 'win32' ? 'i' : '';
  if (!norm.includes('/')) {
    return new RegExp(`(?:^|/)${re}$`, flags);
  }
  return new RegExp(`^${re}$`, flags);
}

function isLikelyBinary(buf) {
  const len = Math.min(buf.length, 4096);
  for (let i = 0; i < len; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

async function resolveSearchRoots(inputPath, config) {
  if (inputPath) {
    const { targetReal, root } = await resolveExistingPath(inputPath, 'ro', config);
    return [{ baseReal: targetReal, rootReal: root.rootReal }];
  }
  if (!config.allowed_roots || config.allowed_roots.length === 0) {
    throw new Error('no directories are whitelisted in config.json (allowed_roots is empty)');
  }
  const out = [];
  for (const entry of config.allowed_roots) {
    try {
      const rootReal = await realpathSafe(entry.path);
      out.push({ baseReal: rootReal, rootReal });
    } catch {
      // skip missing root
    }
  }
  return out;
}

/**
 * Searches inside whitelisted directories only.
 * mode: "grep" (content search) | "glob" (filename matching)
 */
export async function runSearch(args, config) {
  const mode = args.mode || 'grep';
  if (mode !== 'grep' && mode !== 'glob') {
    throw new Error(`unsupported search mode: ${mode}`);
  }
  if (typeof args.pattern !== 'string' || !args.pattern) {
    throw new Error('search.pattern must be a non-empty string');
  }

  const maxResults = Math.max(1, Math.min(MAX_RESULTS_CAP, Number(args.max_results ?? 100)));
  const includeHidden = Boolean(args.include_hidden);
  const caseSensitive = Boolean(args.case_sensitive);
  const useRegex = Boolean(args.regex);
  const globFilter = args.glob ? globToRegExp(args.glob) : null;
  const targetGlobRe = mode === 'glob' ? globToRegExp(args.pattern) : null;

  let contentMatcher = null;
  if (mode === 'grep') {
    if (useRegex) {
      contentMatcher = new RegExp(args.pattern, caseSensitive ? '' : 'i');
    } else {
      const needle = caseSensitive ? args.pattern : args.pattern.toLowerCase();
      contentMatcher = {
        test: (line) => (caseSensitive ? line.includes(needle) : line.toLowerCase().includes(needle)),
      };
    }
  }

  const roots = await resolveSearchRoots(args.path, config);
  const matches = [];
  let truncated = false;
  let scannedFiles = 0;

  async function walk(dirReal, baseReal, rootReal) {
    if (truncated) return;
    let dirents;
    try {
      dirents = await fs.readdir(dirReal, { withFileTypes: true });
    } catch {
      return;
    }
    dirents.sort((a, b) => a.name.localeCompare(b.name));

    for (const d of dirents) {
      if (truncated) return;
      if (!includeHidden && d.name.startsWith('.') && mode === 'grep' && DEFAULT_SKIP_DIRS.has(d.name)) {
        continue;
      }
      if (DEFAULT_SKIP_DIRS.has(d.name) && dirReal !== baseReal) {
        continue;
      }

      const fullPath = path.join(dirReal, d.name);
      let realPath = fullPath;

      if (d.isSymbolicLink()) {
        try {
          realPath = await realpathSafe(fullPath);
        } catch {
          continue;
        }
        if (!isSubPath(rootReal, realPath)) {
          continue;
        }
      }

      if (await isSelfProtected(realPath, config)) {
        continue;
      }

      let st;
      try {
        st = await fs.stat(realPath);
      } catch {
        continue;
      }

      const rel = path.relative(baseReal, fullPath).replace(/\\/g, '/');

      if (st.isDirectory()) {
        if (mode === 'glob' && targetGlobRe.test(rel)) {
          matches.push({ path: fullPath, type: 'directory', size: 0 });
          if (matches.length >= maxResults) {
            truncated = true;
            return;
          }
        }
        await walk(realPath, baseReal, rootReal);
        continue;
      }

      if (!st.isFile()) continue;

      if (mode === 'glob') {
        if (targetGlobRe.test(rel)) {
          matches.push({ path: fullPath, type: 'file', size: st.size });
          if (matches.length >= maxResults) {
            truncated = true;
            return;
          }
        }
        continue;
      }

      // mode === 'grep'
      if (globFilter && !globFilter.test(rel)) continue;
      if (st.size > MAX_GREP_FILE_BYTES) continue;

      let buf;
      try {
        buf = await fs.readFile(realPath);
      } catch {
        continue;
      }
      if (isLikelyBinary(buf)) continue;

      scannedFiles += 1;
      const lines = buf.toString('utf8').split(/\r?\n/);
      for (let idx = 0; idx < lines.length; idx += 1) {
        const line = lines[idx];
        if (contentMatcher.test(line)) {
          matches.push({
            path: fullPath,
            line: idx + 1,
            text: line.length > 300 ? `${line.slice(0, 300)}…` : line,
          });
          if (matches.length >= maxResults) {
            truncated = true;
            return;
          }
        }
      }
    }
  }

  for (const { baseReal, rootReal } of roots) {
    if (truncated) break;
    let st;
    try {
      st = await fs.stat(baseReal);
    } catch {
      continue;
    }
    if (st.isFile()) {
      if (mode === 'grep' && st.size <= MAX_GREP_FILE_BYTES) {
        const buf = await fs.readFile(baseReal);
        if (!isLikelyBinary(buf)) {
          scannedFiles += 1;
          const lines = buf.toString('utf8').split(/\r?\n/);
          for (let idx = 0; idx < lines.length; idx += 1) {
            if (contentMatcher.test(lines[idx])) {
              matches.push({
                path: baseReal,
                line: idx + 1,
                text: lines[idx].length > 300 ? `${lines[idx].slice(0, 300)}…` : lines[idx],
              });
              if (matches.length >= maxResults) {
                truncated = true;
                break;
              }
            }
          }
        }
      } else if (mode === 'glob' && targetGlobRe.test(path.basename(baseReal))) {
        matches.push({ path: baseReal, type: 'file', size: st.size });
      }
    } else if (st.isDirectory()) {
      await walk(baseReal, baseReal, rootReal);
    }
  }

  return {
    mode,
    pattern: args.pattern,
    scanned_files: mode === 'grep' ? scannedFiles : undefined,
    count: matches.length,
    truncated,
    matches,
  };
}
