import crypto from 'node:crypto';
import fsConstants from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { chmodSafe } from '../config.mjs';

const IS_WIN = process.platform === 'win32';
const O_NOFOLLOW = fsConstants.constants?.O_NOFOLLOW ?? 0;

function normalizeForCompare(p, platform = process.platform) {
  const pathMod = platform === 'win32' ? path.win32 : path.posix;
  const resolved = pathMod.resolve(p);
  return platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Cross-platform directory containment check using path.relative.
 * Prevents sibling-prefix bugs (e.g. /sandbox vs /sandbox-evil) and drive mismatches on Windows.
 */
export function isSubPath(rootReal, targetReal, platform = process.platform) {
  const pathMod = platform === 'win32' ? path.win32 : path.posix;
  const r = normalizeForCompare(rootReal, platform);
  const t = normalizeForCompare(targetReal, platform);
  const rel = pathMod.relative(r, t);
  if (rel === '') return true;
  if (rel === '..') return false;
  if (rel.startsWith(`..${pathMod.sep}`)) return false;
  if (pathMod.isAbsolute(rel)) return false;
  return true;
}

function assertValidInputPath(inputPath) {
  if (typeof inputPath !== 'string' || !inputPath.trim()) {
    throw new Error('path must be a non-empty string');
  }
  if (inputPath.includes('\0')) {
    throw new Error('path contains null byte');
  }
  if (!path.isAbsolute(inputPath)) {
    throw new Error(`path must be absolute: ${inputPath}`);
  }
}

export async function realpathSafe(targetPath) {
  if (typeof fs.realpath.native === 'function') {
    return fs.realpath.native(targetPath);
  }
  return fs.realpath(targetPath);
}

/**
 * Returns true if targetReal touches gem-local's own config.json or data directory.
 */
export async function isSelfProtected(targetReal, config) {
  const protectedList = config.protected_paths || [config.configPath, config.dataDir].filter(Boolean);
  for (const p of protectedList) {
    let resolvedProtected;
    try {
      resolvedProtected = await realpathSafe(p);
    } catch {
      resolvedProtected = path.resolve(p);
    }
    if (isSubPath(resolvedProtected, targetReal)) {
      return true;
    }
  }
  return false;
}

async function resolveAllowedRoots(config) {
  const result = [];
  for (const entry of config.allowed_roots || []) {
    try {
      const rootReal = await realpathSafe(entry.path);
      result.push({ rootReal, mode: entry.mode, configuredPath: entry.path });
    } catch {
      // Skip non-existent roots rather than crashing other valid roots
    }
  }
  return result;
}

/**
 * Finds the most specific matching allowed root (longest real path).
 */
function findMatchingRoot(targetReal, resolvedRoots) {
  let best = null;
  for (const root of resolvedRoots) {
    if (isSubPath(root.rootReal, targetReal)) {
      if (!best || root.rootReal.length > best.rootReal.length) {
        best = root;
      }
    }
  }
  return best;
}

/**
 * Validates an existing path against allowed_roots (realpath anti-traversal & anti-symlink-escape)
 * and self-protection rules.
 */
export async function resolveExistingPath(inputPath, requiredMode, config) {
  assertValidInputPath(inputPath);
  if (!config.allowed_roots || config.allowed_roots.length === 0) {
    throw new Error('no directories are whitelisted in config.json (allowed_roots is empty)');
  }

  let targetReal;
  try {
    targetReal = await realpathSafe(inputPath);
  } catch (err) {
    throw new Error(`path does not exist or cannot be resolved: ${inputPath} (${err.code || err.message})`);
  }

  if (await isSelfProtected(targetReal, config)) {
    throw new Error(`access denied: protected gem-local path (${inputPath})`);
  }

  const resolvedRoots = await resolveAllowedRoots(config);
  const root = findMatchingRoot(targetReal, resolvedRoots);
  if (!root) {
    throw new Error(`access denied: path is outside allowed_roots (${inputPath})`);
  }

  if (requiredMode === 'rw' && root.mode !== 'rw') {
    throw new Error(`access denied: path is inside a read-only (ro) root (${root.configuredPath})`);
  }

  return { targetReal, root };
}

/**
 * Validates a write/edit target path.
 * - Rejects symlinks at the target itself.
 * - Walks up to the deepest existing ancestor to validate realpath containment.
 * - Rejects '.' or '..' in non-existent trailing segments.
 */
export async function resolveWriteTarget(inputPath, config) {
  assertValidInputPath(inputPath);
  if (!config.allowed_roots || config.allowed_roots.length === 0) {
    throw new Error('no directories are whitelisted in config.json (allowed_roots is empty)');
  }

  const normalized = path.normalize(inputPath);
  const trailingSegments = [];
  let cursor = normalized;
  let exists = false;
  let targetStat = null;

  try {
    targetStat = await fs.lstat(cursor);
    exists = true;
    if (targetStat.isSymbolicLink()) {
      throw new Error(`access denied: refusing to write/edit symlink target (${inputPath})`);
    }
    if (targetStat.isDirectory()) {
      throw new Error(`access denied: target path is a directory (${inputPath})`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  if (exists) {
    const resolved = await resolveExistingPath(cursor, 'rw', config);
    return {
      targetPath: resolved.targetReal,
      exists: true,
      mode: targetStat.mode & 0o777,
      root: resolved.root,
    };
  }

  // Target does not exist: walk upward to deepest existing ancestor
  while (true) {
    const parent = path.dirname(cursor);
    const seg = path.basename(cursor);
    if (seg === '.' || seg === '..') {
      throw new Error(`access denied: invalid segment "${seg}" in write path (${inputPath})`);
    }
    trailingSegments.unshift(seg);

    if (parent === cursor) {
      throw new Error(`access denied: no existing ancestor directory found for (${inputPath})`);
    }

    try {
      const parentStat = await fs.lstat(parent);
      if (parentStat.isSymbolicLink()) {
        // Resolve symlink parent strictly via realpath and verify containment
        const parentReal = await realpathSafe(parent);
        const candidate = path.join(parentReal, ...trailingSegments);
        if (await isSelfProtected(candidate, config)) {
          throw new Error(`access denied: protected gem-local path (${inputPath})`);
        }
        const resolvedRoots = await resolveAllowedRoots(config);
        const root = findMatchingRoot(parentReal, resolvedRoots);
        if (!root || !isSubPath(root.rootReal, candidate)) {
          throw new Error(`access denied: symlink ancestor escapes allowed_roots (${inputPath})`);
        }
        if (root.mode !== 'rw') {
          throw new Error(`access denied: target root is read-only (${root.configuredPath})`);
        }
        return { targetPath: candidate, exists: false, mode: 0o644, root };
      }

      if (!parentStat.isDirectory()) {
        throw new Error(`access denied: ancestor is not a directory (${parent})`);
      }

      const parentReal = await realpathSafe(parent);
      const candidate = path.join(parentReal, ...trailingSegments);
      if (await isSelfProtected(candidate, config)) {
        throw new Error(`access denied: protected gem-local path (${inputPath})`);
      }
      const resolvedRoots = await resolveAllowedRoots(config);
      const root = findMatchingRoot(parentReal, resolvedRoots);
      if (!root || !isSubPath(root.rootReal, candidate)) {
        throw new Error(`access denied: write target is outside allowed_roots (${inputPath})`);
      }
      if (root.mode !== 'rw') {
        throw new Error(`access denied: target root is read-only (${root.configuredPath})`);
      }
      return { targetPath: candidate, exists: false, mode: 0o644, root };
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
      cursor = parent;
    }
  }
}

/**
 * Atomically writes content to a validated write target.
 * Re-validates containment, rejects symlinks, uses O_NOFOLLOW on POSIX.
 */
export async function safeWriteFile(targetPath, content, config) {
  const checked = await resolveWriteTarget(targetPath, config);
  const parentDir = path.dirname(checked.targetPath);
  await fs.mkdir(parentDir, { recursive: true });

  // Re-verify parent realpath after mkdir (mitigates TOCTOU)
  const parentReal = await realpathSafe(parentDir);
  if (await isSelfProtected(path.join(parentReal, path.basename(checked.targetPath)), config)) {
    throw new Error('access denied: protected gem-local path');
  }
  const resolvedRoots = await resolveAllowedRoots(config);
  const root = findMatchingRoot(parentReal, resolvedRoots);
  if (!root || root.mode !== 'rw') {
    throw new Error('access denied: write parent is outside writable allowed_roots');
  }

  // Re-check target is not a symlink right before rename
  try {
    const st = await fs.lstat(checked.targetPath);
    if (st.isSymbolicLink()) {
      throw new Error('access denied: refusing to overwrite symlink');
    }
    if (st.isDirectory()) {
      throw new Error('access denied: refusing to overwrite directory');
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  const tmpName = `.gemlocal.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const tmpPath = path.join(parentReal, tmpName);
  const flags = fsConstants.constants.O_WRONLY
    | fsConstants.constants.O_CREAT
    | fsConstants.constants.O_EXCL
    | O_NOFOLLOW;

  let handle;
  try {
    handle = await fs.open(tmpPath, flags, IS_WIN ? undefined : checked.mode);
    await handle.writeFile(content, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    await fs.rename(tmpPath, checked.targetPath);
    if (checked.exists) {
      await chmodSafe(checked.targetPath, checked.mode);
    }
  } catch (err) {
    if (handle) {
      try {
        await handle.close();
      } catch {
        // ignore
      }
    }
    try {
      await fs.unlink(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }

  return checked;
}

/**
 * Checks whether a directory itself is inside a writable allowed_root (used by Trust Rules validation).
 */
export async function validateTrustWriteDir(dirPath, config) {
  const { targetReal, root } = await resolveExistingPath(dirPath, 'rw', config);
  const st = await fs.stat(targetReal);
  if (!st.isDirectory()) {
    throw new Error(`trust write_edit_dir must be a directory: ${dirPath}`);
  }
  return { dirReal: targetReal, root };
}
