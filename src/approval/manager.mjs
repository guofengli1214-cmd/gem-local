import crypto from 'node:crypto';
import path from 'node:path';
import { isForbiddenPrefix, matchCommandPrefix } from '../security/cmd-guard.mjs';
import { isSubPath, realpathSafe, resolveExistingPath } from '../security/path-guard.mjs';

function looksLikePathArg(token) {
  if (!token || token.startsWith('-')) return false;
  if (token.startsWith('/') || token.startsWith('~') || /^[A-Za-z]:[\\/]/.test(token)) return true;
  if (token.includes('..')) return true;
  return false;
}

/**
 * Ensures any path-like arguments in a trust-rule candidate command resolve strictly
 * inside allowed_roots (or cannot escape them). If uncertain, returns false so human approves.
 */
async function areCommandArgsSafeForTrust(tokens, cwd, config) {
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (!looksLikePathArg(tok)) continue;
    // Reject obvious traversal tokens
    if (tok.split(/[/\\]/).includes('..')) return false;
    const candidate = path.isAbsolute(tok) ? tok : path.resolve(cwd, tok);
    try {
      await resolveExistingPath(candidate, 'ro', config);
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Checks if an operation matches an active Trust Rule.
 * NEVER matches if:
 *  - trust_rules.paused is true
 *  - tool is bash kill
 *  - cmdCheck is not eligibleForTrustRule (high risk / shell metacharacters / dynamic expansion)
 *  - write/edit dir is outside an active rw allowed_root
 */
export async function matchTrustRule(reqObj, config) {
  const rules = config.trust_rules;
  if (!rules || rules.paused) return null;

  if (reqObj.tool === 'write' || reqObj.tool === 'edit') {
    if (!reqObj.targetPath || !Array.isArray(rules.write_edit_dirs) || rules.write_edit_dirs.length === 0) {
      return null;
    }
    const targetNorm = path.resolve(reqObj.targetPath);
    for (const ruleDir of rules.write_edit_dirs) {
      let ruleReal;
      try {
        // Must itself be inside a writable allowed_root
        const resolved = await resolveExistingPath(ruleDir, 'rw', config);
        ruleReal = resolved.targetReal;
      } catch {
        continue;
      }
      let targetCheck = targetNorm;
      try {
        targetCheck = await realpathSafe(targetNorm);
      } catch {
        // New file inside existing dir — parent was already realpath-verified by path-guard
      }
      if (isSubPath(ruleReal, targetCheck)) {
        return {
          id: `dir:${ruleDir}`,
          type: 'write_edit_dir',
          label: `write/edit in ${ruleDir}`,
        };
      }
    }
    return null;
  }

  if (reqObj.tool === 'bash' && reqObj.action === 'run') {
    const check = reqObj.cmdCheck;
    if (!check || !check.eligibleForTrustRule || !Array.isArray(check.tokens) || check.tokens.length === 0) {
      return null;
    }

    const argsSafe = await areCommandArgsSafeForTrust(check.tokens, reqObj.cwd, config);
    if (!argsSafe) return null;

    // 1. Check readonly command presets
    if (rules.readonly_commands?.enabled && Array.isArray(rules.readonly_commands.commands)) {
      for (const cmd of rules.readonly_commands.commands) {
        if (isForbiddenPrefix(cmd)) continue;
        if (matchCommandPrefix(check.tokens, cmd)) {
          return {
            id: `ro:${cmd}`,
            type: 'readonly_command',
            label: `readonly preset: ${cmd}`,
          };
        }
      }
    }

    // 2. Check custom command prefixes
    if (Array.isArray(rules.command_prefixes)) {
      for (const prefix of rules.command_prefixes) {
        if (isForbiddenPrefix(prefix)) continue;
        if (matchCommandPrefix(check.tokens, prefix)) {
          return {
            id: `prefix:${prefix}`,
            type: 'command_prefix',
            label: `prefix: ${prefix}`,
          };
        }
      }
    }
  }

  return null;
}

/**
 * Approval queue manager.
 * When config.approval_enabled is false (default), write/edit/bash execute directly while
 * OAuth, directory whitelist, self-protection, dangerous-command hard-deny, and audit log remain active.
 * When config.approval_enabled is true, high-risk commands and shell metacharacters always require human approval.
 */
export class ApprovalManager {
  constructor(config, { onNotify } = {}) {
    this.config = config;
    this.onNotify = onNotify || null;
    this._pending = new Map();
    this._listeners = new Set();
  }

  onEvent(fn) {
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  _emit(type, payload) {
    for (const fn of this._listeners) {
      try {
        fn(type, payload);
      } catch {
        // ignore listener errors
      }
    }
  }

  listPending() {
    const out = [];
    for (const entry of this._pending.values()) {
      out.push(entry.publicView);
    }
    return out;
  }

  async requestApproval(reqObj) {
    if (!this.config.approval_enabled) {
      return {
        approved: true,
        decision: 'auto_allowed',
        channel: 'approval_disabled',
        matchedRule: null,
      };
    }

    // Trust rules are checked ONLY for non-high-risk, non-chained operations when not paused.
    const matchedRule = await matchTrustRule(reqObj, this.config);
    if (matchedRule) {
      return {
        approved: true,
        decision: 'approved_by_rule',
        channel: 'rule',
        matchedRule,
      };
    }

    const id = crypto.randomBytes(4).toString('hex');
    const timeoutMs = Math.round(this.config.approval_timeout_sec * 1000);
    const createdAt = Date.now();
    const expiresAt = createdAt + timeoutMs;

    const publicView = {
      id,
      tool: reqObj.tool,
      action: reqObj.action || null,
      title: reqObj.title || `${reqObj.tool}`,
      summary: reqObj.summary || '',
      detail: reqObj.detail || '',
      risk_level: reqObj.risk_level || 'normal',
      risk_reasons: reqObj.risk_reasons || [],
      created_at: new Date(createdAt).toISOString(),
      expires_at: expiresAt,
      timeout_sec: this.config.approval_timeout_sec,
    };

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this._finish(id, {
          approved: false,
          decision: 'denied_timeout',
          channel: 'timeout',
          matchedRule: null,
        });
      }, timeoutMs);
      timer.unref?.();

      this._pending.set(id, { publicView, resolve, timer, settled: false });
      this._emit('pending_added', publicView);

      if (this.onNotify) {
        try {
          this.onNotify(publicView);
        } catch {
          // ignore notification failures
        }
      }
    });
  }

  _finish(id, result) {
    const entry = this._pending.get(id);
    if (!entry || entry.settled) return false;
    entry.settled = true;
    clearTimeout(entry.timer);
    this._pending.delete(id);
    this._emit('pending_resolved', {
      id,
      decision: result.decision,
      channel: result.channel,
    });
    entry.resolve(result);
    return true;
  }

  decide(id, approved, channel = 'web') {
    const result = {
      approved: Boolean(approved),
      decision: approved ? 'approved' : 'denied_user',
      channel,
      matchedRule: null,
    };
    return this._finish(id, result);
  }

  cancelAll() {
    for (const id of [...this._pending.keys()]) {
      this._finish(id, {
        approved: false,
        decision: 'denied_shutdown',
        channel: 'system',
        matchedRule: null,
      });
    }
  }
}
