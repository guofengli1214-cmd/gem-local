import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { chmodSafe, ensurePrivateDir } from '../config.mjs';

const IS_WIN = process.platform === 'win32';

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

export function sha256Base64Url(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('base64url');
}

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function normalizePairingCode(raw) {
  return String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

async function atomicWriteJson(filePath, data) {
  const absPath = path.resolve(filePath);
  const dir = path.dirname(absPath);
  await ensurePrivateDir(dir);
  const tmpPath = path.join(dir, `.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`);
  await fs.writeFile(tmpPath, JSON.stringify(data, null, 2) + '\n', {
    encoding: 'utf8',
    mode: IS_WIN ? undefined : 0o600,
  });
  await chmodSafe(tmpPath, 0o600);
  await fs.rename(tmpPath, absPath);
  await chmodSafe(absPath, 0o600);
}

export class OAuthStore {
  constructor(storePath, pairingPath) {
    this.storePath = path.resolve(storePath);
    this.pairingPath = path.resolve(pairingPath);
    this.clients = {};
    this.accessTokens = {};
    this.refreshTokens = {};
    // Auth codes are ephemeral, in-memory only, 60s TTL, keyed by SHA-256 hash
    this.authCodes = new Map();
    this._saveQueue = Promise.resolve();
  }

  async load() {
    await ensurePrivateDir(path.dirname(this.storePath));
    try {
      const text = await fs.readFile(this.storePath, 'utf8');
      const parsed = JSON.parse(text);
      this.clients = parsed.clients && typeof parsed.clients === 'object' ? parsed.clients : {};
      this.accessTokens = parsed.access_tokens && typeof parsed.access_tokens === 'object' ? parsed.access_tokens : {};
      this.refreshTokens = parsed.refresh_tokens && typeof parsed.refresh_tokens === 'object' ? parsed.refresh_tokens : {};
      this.pruneExpired();
    } catch {
      this.clients = {};
      this.accessTokens = {};
      this.refreshTokens = {};
    }
  }

  persist() {
    this.pruneExpired();
    const snapshot = {
      version: 1,
      clients: this.clients,
      access_tokens: this.accessTokens,
      refresh_tokens: this.refreshTokens,
    };
    const op = this._saveQueue.then(() => atomicWriteJson(this.storePath, snapshot));
    this._saveQueue = op.catch(() => {});
    return op;
  }

  pruneExpired() {
    const now = Date.now();
    for (const [h, rec] of Object.entries(this.accessTokens)) {
      if (!rec || rec.revoked || now >= rec.expires_at) {
        delete this.accessTokens[h];
      }
    }
    for (const [h, rec] of Object.entries(this.refreshTokens)) {
      // Keep recently used refresh tokens until expiry so reuse detection stays effective
      if (!rec || now >= rec.expires_at) {
        delete this.refreshTokens[h];
      }
    }
    for (const [h, rec] of this.authCodes.entries()) {
      if (!rec || now >= rec.expires_at) {
        this.authCodes.delete(h);
      }
    }
  }

  // --- Pairing codes (persisted as SHA-256 hashes in pairing.json for CLI <-> server interop) ---

  async _readPairingCodes() {
    try {
      const text = await fs.readFile(this.pairingPath, 'utf8');
      const parsed = JSON.parse(text);
      const list = Array.isArray(parsed.codes) ? parsed.codes : [];
      const now = Date.now();
      return list.filter((c) => c && typeof c.hash === 'string' && now < c.expires_at);
    } catch {
      return [];
    }
  }

  async createPairingCode(ttlSec = 600) {
    const raw = crypto.randomBytes(4).toString('hex').toUpperCase();
    const formatted = `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
    const hash = sha256Hex(raw);
    const expiresAt = Date.now() + ttlSec * 1000;

    const existing = await this._readPairingCodes();
    const updated = [...existing.slice(-4), { hash, expires_at: expiresAt }];
    await atomicWriteJson(this.pairingPath, { codes: updated });
    return { code: formatted, expires_at: expiresAt };
  }

  async consumePairingCode(rawCode) {
    const norm = normalizePairingCode(rawCode);
    if (norm.length < 6) return false;
    const targetHash = sha256Hex(norm);
    const existing = await this._readPairingCodes();
    let matchedIdx = -1;
    for (let i = 0; i < existing.length; i += 1) {
      if (timingSafeEqualStr(existing[i].hash, targetHash)) {
        matchedIdx = i;
        break;
      }
    }
    if (matchedIdx === -1) return false;
    existing.splice(matchedIdx, 1);
    await atomicWriteJson(this.pairingPath, { codes: existing });
    return true;
  }

  // --- Clients (secret stored ONLY as SHA-256 hash) ---

  countDynamicClients() {
    return Object.values(this.clients).filter((c) => c.dynamic).length;
  }

  async registerClient({
    client_name = 'MCP Client',
    redirect_uris = [],
    token_endpoint_auth_method = 'none',
    dynamic = true,
  }) {
    const clientId = `gem_${randomToken(16)}`;
    const authMethod = ['client_secret_basic', 'client_secret_post', 'none'].includes(token_endpoint_auth_method)
      ? token_endpoint_auth_method
      : 'none';
    const clientSecret = authMethod === 'none' ? null : `sec_${randomToken(24)}`;
    const record = {
      client_id: clientId,
      client_name: String(client_name).slice(0, 120),
      redirect_uris: [...redirect_uris],
      token_endpoint_auth_method: authMethod,
      client_secret_hash: clientSecret ? sha256Hex(clientSecret) : null,
      dynamic: Boolean(dynamic),
      created_at: new Date().toISOString(),
    };
    this.clients[clientId] = record;
    await this.persist();
    return { client: record, client_secret: clientSecret };
  }

  getClient(clientId) {
    if (!clientId || typeof clientId !== 'string') return null;
    return this.clients[clientId] || null;
  }

  verifyClientSecret(client, providedSecret) {
    if (!client) return false;
    if (!client.client_secret_hash) {
      return !providedSecret;
    }
    if (typeof providedSecret !== 'string' || !providedSecret) return false;
    return timingSafeEqualStr(client.client_secret_hash, sha256Hex(providedSecret));
  }

  // --- Authorization codes (60s single-use, in-memory only) ---

  createAuthCode({ client_id, redirect_uri, code_challenge, resource, scope }) {
    const rawCode = `code_${randomToken(24)}`;
    const hash = sha256Hex(rawCode);
    this.authCodes.set(hash, {
      client_id,
      redirect_uri,
      code_challenge,
      resource: resource || null,
      scope: scope || 'mcp',
      expires_at: Date.now() + 60_000,
    });
    return rawCode;
  }

  consumeAuthCode(rawCode) {
    if (typeof rawCode !== 'string' || !rawCode) return null;
    const hash = sha256Hex(rawCode);
    const rec = this.authCodes.get(hash);
    if (!rec) return null;
    this.authCodes.delete(hash);
    if (Date.now() >= rec.expires_at) return null;
    return rec;
  }

  // --- Tokens (hashed at rest, refresh rotation + family reuse revocation) ---

  async issueTokenPair({ client_id, scope = 'mcp', resource = null, family_id = null, config }) {
    const now = Date.now();
    const accessTtl = config.oauth.access_token_ttl_sec;
    const refreshTtl = config.oauth.refresh_token_ttl_sec;
    const familyId = family_id || crypto.randomUUID();

    const accessToken = `at_${randomToken(32)}`;
    const refreshToken = `rt_${randomToken(32)}`;

    this.accessTokens[sha256Hex(accessToken)] = {
      client_id,
      scope,
      resource,
      family_id: familyId,
      created_at: now,
      expires_at: now + accessTtl * 1000,
      revoked: false,
    };

    this.refreshTokens[sha256Hex(refreshToken)] = {
      client_id,
      scope,
      resource,
      family_id: familyId,
      created_at: now,
      expires_at: now + refreshTtl * 1000,
      used: false,
      revoked: false,
    };

    await this.persist();
    return {
      access_token: accessToken,
      refresh_token: refreshToken,
      token_type: 'Bearer',
      expires_in: accessTtl,
      scope,
    };
  }

  verifyAccessToken(rawToken, expectedResource = null) {
    if (typeof rawToken !== 'string' || !rawToken) return null;
    const hash = sha256Hex(rawToken);
    const rec = this.accessTokens[hash];
    if (!rec) return null;
    if (rec.revoked || Date.now() >= rec.expires_at) return null;
    if (expectedResource && rec.resource && rec.resource !== expectedResource) {
      return null;
    }
    return rec;
  }

  async revokeFamily(familyId) {
    for (const rec of Object.values(this.accessTokens)) {
      if (rec.family_id === familyId) rec.revoked = true;
    }
    for (const rec of Object.values(this.refreshTokens)) {
      if (rec.family_id === familyId) rec.revoked = true;
    }
    await this.persist();
  }

  async rotateRefreshToken(rawToken, clientId, config) {
    if (typeof rawToken !== 'string' || !rawToken) {
      return { error: 'invalid_grant' };
    }
    const hash = sha256Hex(rawToken);
    const rec = this.refreshTokens[hash];
    if (!rec) {
      return { error: 'invalid_grant' };
    }
    if (rec.client_id !== clientId) {
      return { error: 'invalid_grant' };
    }
    if (Date.now() >= rec.expires_at) {
      return { error: 'invalid_grant' };
    }
    // Reuse detection: if an already-used or revoked refresh token is presented, revoke the whole family.
    if (rec.used || rec.revoked) {
      await this.revokeFamily(rec.family_id);
      return { error: 'reuse_detected', family_id: rec.family_id };
    }

    rec.used = true;
    const pair = await this.issueTokenPair({
      client_id: rec.client_id,
      scope: rec.scope,
      resource: rec.resource,
      family_id: rec.family_id,
      config,
    });
    return { pair };
  }

  async revokeToken(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken) return;
    const hash = sha256Hex(rawToken);
    if (this.accessTokens[hash]) {
      this.accessTokens[hash].revoked = true;
    }
    if (this.refreshTokens[hash]) {
      const fam = this.refreshTokens[hash].family_id;
      await this.revokeFamily(fam);
      return;
    }
    await this.persist();
  }

  async revokeAll() {
    this.accessTokens = {};
    this.refreshTokens = {};
    this.authCodes.clear();
    await this.persist();
  }
}
