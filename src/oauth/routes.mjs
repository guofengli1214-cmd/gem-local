import crypto from 'node:crypto';
import { sha256Base64Url, timingSafeEqualStr } from './store.mjs';

const MAX_BODY_BYTES = 64 * 1024;
const DCR_LIMIT_PER_MIN = 10;

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sendJson(res, status, body, extraHeaders = {}, headOnly = false) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    ...extraHeaders,
  });
  res.end(headOnly ? undefined : payload);
}

function sendHtml(res, status, html, { scriptNonce = null } = {}) {
  const scriptSrc = scriptNonce ? ` script-src 'nonce-${scriptNonce}';` : '';
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    // Omit form-action intentionally: Chromium enforces form-action across multi-hop
    // OAuth 302 redirect chains (e.g. oauth-redirect.googleusercontent.com -> gemini.google.com).
    'Content-Security-Policy': `default-src 'none'; style-src 'unsafe-inline';${scriptSrc} base-uri 'none'; frame-ancestors 'none'`,
  });
  res.end(html);
}

function redactRedirectUrl(urlObj) {
  const clone = new URL(urlObj.toString());
  if (clone.searchParams.has('code')) {
    clone.searchParams.set('code', 'REDACTED');
  }
  return clone.toString();
}

function normalizeResource(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().replace(/\/+$/, '');
}

async function readBody(req, limit = MAX_BODY_BYTES) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > limit) {
      throw new Error('request body too large');
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Matches redirect_uri against allowlist patterns.
 * Supports exact match or trailing `*` prefix match within the same exact origin.
 */
export function isRedirectUriAllowed(uri, allowlist) {
  if (typeof uri !== 'string' || !uri) return false;
  let parsed;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  // Enforce https (except explicit localhost in local testing)
  const isLocalHttp = parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
  if (parsed.protocol !== 'https:' && !isLocalHttp) {
    return false;
  }
  if (parsed.hash) return false;

  for (const pattern of allowlist || []) {
    if (pattern === uri) return true;
    if (pattern.endsWith('*')) {
      const prefix = pattern.slice(0, -1);
      try {
        const prefixUrl = new URL(prefix);
        if (
          parsed.origin === prefixUrl.origin &&
          uri.startsWith(prefix)
        ) {
          return true;
        }
      } catch {
        // ignore malformed pattern
      }
    }
  }
  return false;
}

function parseClientCredentials(req, params) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Basic ')) {
    try {
      const decoded = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
      const idx = decoded.indexOf(':');
      if (idx > 0) {
        return {
          client_id: decodeURIComponent(decoded.slice(0, idx)),
          client_secret: decodeURIComponent(decoded.slice(idx + 1)),
          method: 'client_secret_basic',
        };
      }
    } catch {
      // fall through
    }
  }
  return {
    client_id: params.get('client_id') || '',
    client_secret: params.get('client_secret') || '',
    method: params.get('client_secret') ? 'client_secret_post' : 'none',
  };
}

function renderConsentPage({ clientName, redirectUri, scope, state, codeChallenge, resource, clientId, csrfToken, scriptNonce, error }) {
  const errBlock = error
    ? `<div class="err">${escapeHtml(error)}</div>`
    : '';
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>gem-local 授权确认</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f1115; color: #e8eaed; margin: 0; padding: 32px 16px; }
  .card { max-width: 440px; margin: 0 auto; background: #181b22; border: 1px solid #2a2f3a; border-radius: 12px; padding: 24px; box-shadow: 0 12px 32px rgba(0,0,0,.45); }
  h1 { font-size: 18px; margin: 0 0 8px; }
  p { color: #a7b0be; font-size: 13px; line-height: 1.5; margin: 0 0 16px; }
  .meta { background: #111318; border: 1px solid #232833; border-radius: 8px; padding: 12px; font-size: 12px; margin-bottom: 16px; word-break: break-all; }
  .meta div { margin: 4px 0; }
  .meta b { color: #cbd2dc; }
  label { display: block; font-size: 13px; margin-bottom: 6px; color: #d6dbe3; }
  input[type=text] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #353c4a; background: #0f1115; color: #fff; font-size: 16px; letter-spacing: 2px; text-transform: uppercase; }
  .err { background: #3b191d; border: 1px solid #8a2c35; color: #ffb3ba; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }
  .actions { display: flex; gap: 10px; margin-top: 18px; }
  button { flex: 1; padding: 10px 14px; border-radius: 8px; border: 0; font-size: 14px; font-weight: 600; cursor: pointer; }
  button:disabled { opacity: 0.65; cursor: not-allowed; }
  .approve { background: #2f81f7; color: #fff; }
  .deny { background: #2a2f3a; color: #d6dbe3; }
</style>
</head>
<body>
<div class="card">
  <h1>gem-local OAuth 2.1 授权</h1>
  <p>外部应用请求通过 MCP 连接你的本地 <b>gem-local</b> 服务。为防止未授权访问，请输入本机终端或 <code>127.0.0.1:8788</code> 生成的一次性配对码。</p>
  ${errBlock}
  <div class="meta">
    <div><b>应用：</b>${escapeHtml(clientName)}</div>
    <div><b>回调：</b>${escapeHtml(redirectUri)}</div>
    <div><b>范围：</b>${escapeHtml(scope || 'mcp')}</div>
    ${resource ? `<div><b>资源：</b>${escapeHtml(resource)}</div>` : ''}
  </div>
  <form id="consentForm" method="post" action="/oauth/authorize">
    <input type="hidden" name="csrf" value="${escapeHtml(csrfToken)}">
    <input type="hidden" name="client_id" value="${escapeHtml(clientId)}">
    <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}">
    <input type="hidden" name="scope" value="${escapeHtml(scope || 'mcp')}">
    <input type="hidden" name="state" value="${escapeHtml(state || '')}">
    <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="resource" value="${escapeHtml(resource || '')}">
    <input type="hidden" name="decision" id="decisionInput" value="">
    <label for="pairing_code">本地一次性配对码（10 分钟内有效）</label>
    <input id="pairing_code" name="pairing_code" type="text" placeholder="ABCD-EFGH" autocomplete="off" required>
    <div class="actions">
      <button type="submit" id="denyBtn" data-decision="deny" class="deny" formnovalidate>拒绝</button>
      <button type="submit" id="approveBtn" data-decision="approve" class="approve">批准连接</button>
    </div>
  </form>
</div>
<script nonce="${escapeHtml(scriptNonce)}">
(function () {
  var form = document.getElementById('consentForm');
  var decisionInput = document.getElementById('decisionInput');
  var pairingInput = document.getElementById('pairing_code');
  var approveBtn = document.getElementById('approveBtn');
  var denyBtn = document.getElementById('denyBtn');
  var submitting = false;

  approveBtn.addEventListener('click', function () {
    if (submitting) return;
    decisionInput.value = 'approve';
    pairingInput.required = true;
  });

  denyBtn.addEventListener('click', function () {
    if (submitting) return;
    decisionInput.value = 'deny';
    pairingInput.required = false;
  });

  pairingInput.addEventListener('keydown', function (e) {
    if (e.key === 'Enter' && !submitting) {
      decisionInput.value = 'approve';
      pairingInput.required = true;
    }
  });

  form.addEventListener('submit', function (e) {
    if (submitting) {
      e.preventDefault();
      return;
    }
    var action = decisionInput.value || 'approve';
    decisionInput.value = action;
    submitting = true;
    approveBtn.disabled = true;
    denyBtn.disabled = true;
    if (action === 'deny') {
      denyBtn.textContent = '正在取消，请稍候…';
    } else {
      approveBtn.textContent = '正在连接，请稍候…';
    }
  });

  window.addEventListener('pageshow', function (e) {
    if (e.persisted) {
      submitting = false;
      approveBtn.disabled = false;
      denyBtn.disabled = false;
      approveBtn.textContent = '批准连接';
      denyBtn.textContent = '拒绝';
    }
  });
})();
</script>
</body>
</html>`;
}

export function createOAuthHandler({ config, store, audit, logger = null }) {
  const csrfTokens = new Map();
  const dcrHits = new Map();

  function logLine(msg) {
    if (typeof logger === 'function') {
      logger(msg);
    }
  }

  function issuer() {
    const raw = String(config.public_url || '').trim().replace(/\/+$/, '');
    return raw || `http://${config.mcp_host}:${config.mcp_port}`;
  }

  function mcpResource() {
    return `${issuer()}/mcp`;
  }

  function isValidMcpResource(raw) {
    const norm = normalizeResource(raw);
    if (!norm) return true;
    return norm === normalizeResource(issuer()) || norm === normalizeResource(mcpResource());
  }

  function pruneCsrf() {
    const now = Date.now();
    for (const [k, exp] of csrfTokens.entries()) {
      if (now >= exp) csrfTokens.delete(k);
    }
  }

  function checkDcrRateLimit(ip) {
    const now = Date.now();
    const windowStart = now - 60_000;
    const hits = (dcrHits.get(ip) || []).filter((t) => t > windowStart);
    if (hits.length >= DCR_LIMIT_PER_MIN) {
      dcrHits.set(ip, hits);
      return false;
    }
    hits.push(now);
    dcrHits.set(ip, hits);
    return true;
  }

  /**
   * Handles all OAuth & well-known routes. Returns true if the request was handled.
   */
  async function handleRequest(req, res, url) {
    const p = url.pathname;
    const iss = issuer();
    const resource = mcpResource();

    // RFC 9728 Protected Resource Metadata
    const isReadMethod = req.method === 'GET' || req.method === 'HEAD';
    if (isReadMethod && (p === '/.well-known/oauth-protected-resource' || p === '/.well-known/oauth-protected-resource/mcp')) {
      sendJson(res, 200, {
        resource,
        authorization_servers: [iss],
        bearer_methods_supported: ['header'],
        scopes_supported: ['mcp'],
      }, {}, req.method === 'HEAD');
      return true;
    }

    // RFC 8414 Authorization Server Metadata (and OIDC discovery alias)
    if (isReadMethod && (p === '/.well-known/oauth-authorization-server' || p === '/.well-known/openid-configuration')) {
      sendJson(res, 200, {
        issuer: iss,
        authorization_endpoint: `${iss}/oauth/authorize`,
        token_endpoint: `${iss}/oauth/token`,
        registration_endpoint: config.oauth.dcr_enabled ? `${iss}/oauth/register` : undefined,
        revocation_endpoint: `${iss}/oauth/revoke`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
        scopes_supported: ['mcp'],
        authorization_response_iss_parameter_supported: true,
      }, {}, req.method === 'HEAD');
      return true;
    }

    // RFC 7591 Dynamic Client Registration
    if (req.method === 'POST' && p === '/oauth/register') {
      if (!config.oauth.dcr_enabled) {
        sendJson(res, 403, { error: 'access_denied', error_description: 'dynamic client registration is disabled' });
        return true;
      }
      const ip = req.socket?.remoteAddress || 'unknown';
      if (!checkDcrRateLimit(ip)) {
        sendJson(res, 429, { error: 'too_many_requests', error_description: 'rate limit exceeded' });
        return true;
      }
      if (store.countDynamicClients() >= config.oauth.max_clients) {
        sendJson(res, 400, { error: 'invalid_client_metadata', error_description: 'max dynamic clients reached' });
        return true;
      }
      let body;
      try {
        body = JSON.parse(await readBody(req));
      } catch {
        sendJson(res, 400, { error: 'invalid_request', error_description: 'invalid JSON body' });
        return true;
      }
      const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
      if (redirectUris.length === 0) {
        sendJson(res, 400, { error: 'invalid_redirect_uri', error_description: 'redirect_uris is required' });
        return true;
      }
      for (const uri of redirectUris) {
        if (!isRedirectUriAllowed(uri, config.oauth.allowed_redirect_uris)) {
          await audit.log({
            event: 'oauth_register',
            decision: 'denied_policy',
            params_summary: { redirect_uri: String(uri).slice(0, 120) },
          });
          sendJson(res, 400, { error: 'invalid_redirect_uri', error_description: 'redirect_uri not in allowlist' });
          return true;
        }
      }
      const { client, client_secret } = await store.registerClient({
        client_name: body.client_name || 'MCP Client',
        redirect_uris: redirectUris,
        token_endpoint_auth_method: body.token_endpoint_auth_method || 'none',
        dynamic: true,
      });
      await audit.log({
        event: 'oauth_register',
        decision: 'approved',
        client_id: client.client_id,
        params_summary: { client_name: client.client_name, redirect_count: redirectUris.length },
      });
      sendJson(res, 201, {
        client_id: client.client_id,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        ...(client_secret ? { client_secret, client_secret_expires_at: 0 } : {}),
        client_name: client.client_name,
        redirect_uris: client.redirect_uris,
        token_endpoint_auth_method: client.token_endpoint_auth_method,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
      });
      return true;
    }

    // OAuth 2.1 Authorization Endpoint (GET)
    if (req.method === 'GET' && p === '/oauth/authorize') {
      const q = url.searchParams;
      const responseType = q.get('response_type');
      const clientId = q.get('client_id');
      const redirectUri = q.get('redirect_uri');
      const state = q.get('state') || '';
      const scope = q.get('scope') || 'mcp';
      const codeChallenge = q.get('code_challenge') || '';
      const codeChallengeMethod = q.get('code_challenge_method') || '';
      const reqResource = q.get('resource') || '';

      if (responseType !== 'code') {
        sendJson(res, 400, { error: 'unsupported_response_type' });
        return true;
      }
      const client = store.getClient(clientId);
      if (!client) {
        sendJson(res, 400, { error: 'invalid_client', error_description: 'unknown client_id' });
        return true;
      }
      if (!redirectUri || !client.redirect_uris.includes(redirectUri) || !isRedirectUriAllowed(redirectUri, config.oauth.allowed_redirect_uris)) {
        sendJson(res, 400, { error: 'invalid_redirect_uri' });
        return true;
      }
      if (codeChallengeMethod !== 'S256' || codeChallenge.length < 43 || codeChallenge.length > 128) {
        sendJson(res, 400, { error: 'invalid_request', error_description: 'PKCE S256 code_challenge is mandatory' });
        return true;
      }
      if (!isValidMcpResource(reqResource)) {
        sendJson(res, 400, { error: 'invalid_target', error_description: 'unsupported resource parameter' });
        return true;
      }

      pruneCsrf();
      const csrfToken = crypto.randomBytes(24).toString('base64url');
      const scriptNonce = crypto.randomBytes(16).toString('base64url');
      csrfTokens.set(csrfToken, Date.now() + 10 * 60_000);

      sendHtml(
        res,
        200,
        renderConsentPage({
          clientName: client.client_name,
          clientId,
          redirectUri,
          scope,
          state,
          codeChallenge,
          resource: reqResource ? mcpResource() : '',
          csrfToken,
          scriptNonce,
        }),
        { scriptNonce },
      );
      return true;
    }

    // OAuth 2.1 Authorization Endpoint (POST)
    if (req.method === 'POST' && p === '/oauth/authorize') {
      let bodyText;
      try {
        bodyText = await readBody(req);
      } catch {
        sendJson(res, 400, { error: 'invalid_request' });
        return true;
      }
      const form = new URLSearchParams(bodyText);
      const csrf = form.get('csrf') || '';
      pruneCsrf();
      if (!csrf || !csrfTokens.has(csrf)) {
        sendHtml(res, 403, '<h3>CSRF token expired or invalid. Please restart authorization.</h3>');
        return true;
      }
      // Single-use CSRF token: consume immediately upon validation
      csrfTokens.delete(csrf);

      const clientId = form.get('client_id') || '';
      const redirectUri = form.get('redirect_uri') || '';
      const state = form.get('state') || '';
      const scope = form.get('scope') || 'mcp';
      const codeChallenge = form.get('code_challenge') || '';
      const codeChallengeMethod = form.get('code_challenge_method') || '';
      const reqResource = form.get('resource') || '';
      const decision = form.get('decision') || 'deny';
      const pairingCode = form.get('pairing_code') || '';

      const client = store.getClient(clientId);
      if (!client || !client.redirect_uris.includes(redirectUri) || !isRedirectUriAllowed(redirectUri, config.oauth.allowed_redirect_uris)) {
        sendJson(res, 400, { error: 'invalid_request' });
        return true;
      }
      if (codeChallengeMethod !== 'S256' || codeChallenge.length < 43 || codeChallenge.length > 128) {
        sendJson(res, 400, { error: 'invalid_request' });
        return true;
      }
      if (!isValidMcpResource(reqResource)) {
        sendJson(res, 400, { error: 'invalid_target', error_description: 'unsupported resource parameter' });
        return true;
      }

      const canonicalResource = mcpResource();

      if (decision !== 'approve') {
        const dest = new URL(redirectUri);
        dest.searchParams.set('error', 'access_denied');
        if (state) dest.searchParams.set('state', state);
        dest.searchParams.set('iss', iss);
        const redactedLocation = redactRedirectUrl(dest);
        logLine(`[oauth] 302 authorize (denied) state_len=${state.length} -> ${redactedLocation}`);
        await audit.log({
          event: 'oauth_authorize',
          client_id: clientId,
          decision: 'denied_user',
          params_summary: {
            redirect_location: redactedLocation,
            has_state: Boolean(state),
            state_len: state.length,
            resource: reqResource ? canonicalResource : null,
          },
        });
        res.writeHead(302, { Location: dest.toString(), 'Cache-Control': 'no-store' });
        res.end();
        return true;
      }

      const validPairing = await store.consumePairingCode(pairingCode);
      if (!validPairing) {
        const nextCsrf = crypto.randomBytes(24).toString('base64url');
        const scriptNonce = crypto.randomBytes(16).toString('base64url');
        csrfTokens.set(nextCsrf, Date.now() + 10 * 60_000);
        await audit.log({
          event: 'oauth_authorize',
          client_id: clientId,
          decision: 'denied_policy',
          error: 'invalid or expired pairing code',
        });
        sendHtml(
          res,
          403,
          renderConsentPage({
            clientName: client.client_name,
            clientId,
            redirectUri,
            scope,
            state,
            codeChallenge,
            resource: reqResource ? canonicalResource : '',
            csrfToken: nextCsrf,
            scriptNonce,
            error: '配对码无效或已过期，请在本机重新生成后重试。',
          }),
          { scriptNonce },
        );
        return true;
      }

      const code = store.createAuthCode({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        resource: canonicalResource,
        scope,
      });

      const dest = new URL(redirectUri);
      dest.searchParams.set('code', code);
      if (state) dest.searchParams.set('state', state);
      dest.searchParams.set('iss', iss);
      const redactedLocation = redactRedirectUrl(dest);
      logLine(`[oauth] 302 authorize (approved) state_len=${state.length} -> ${redactedLocation}`);
      await audit.log({
        event: 'oauth_authorize',
        client_id: clientId,
        decision: 'approved',
        params_summary: {
          redirect_location: redactedLocation,
          has_state: Boolean(state),
          state_len: state.length,
          resource: canonicalResource,
        },
      });
      res.writeHead(302, { Location: dest.toString(), 'Cache-Control': 'no-store' });
      res.end();
      return true;
    }

    // OAuth 2.1 Token Endpoint
    if (req.method === 'POST' && p === '/oauth/token') {
      let bodyText;
      try {
        bodyText = await readBody(req);
      } catch {
        sendJson(res, 400, { error: 'invalid_request' });
        return true;
      }

      let params;
      const contentType = String(req.headers['content-type'] || '');
      if (contentType.includes('application/json')) {
        try {
          const obj = JSON.parse(bodyText);
          params = new URLSearchParams(Object.entries(obj).map(([k, v]) => [k, String(v)]));
        } catch {
          sendJson(res, 400, { error: 'invalid_request' });
          return true;
        }
      } else {
        params = new URLSearchParams(bodyText);
      }

      const grantType = params.get('grant_type');
      const creds = parseClientCredentials(req, params);
      logLine(
        `[oauth] token request grant_type=${grantType || '-'} client_id=${creds.client_id || '-'} auth_method=${creds.method} has_code=${params.has('code')} has_verifier=${params.has('code_verifier')} redirect_uri=${params.get('redirect_uri') || '-'} resource=${params.get('resource') || '-'}`,
      );
      const client = store.getClient(creds.client_id);
      if (!client || !store.verifyClientSecret(client, creds.client_secret)) {
        logLine(`[oauth] token rejected: invalid_client (client_id=${creds.client_id || 'missing'}, method=${creds.method})`);
        await audit.log({
          event: 'oauth_token',
          client_id: creds.client_id || null,
          decision: 'denied_policy',
          params_summary: { grant_type: grantType || null, auth_method: creds.method },
          error: 'invalid_client',
        });
        sendJson(res, 401, { error: 'invalid_client' });
        return true;
      }

      const reqResource = params.get('resource') || '';
      if (!isValidMcpResource(reqResource)) {
        logLine(`[oauth] token rejected: invalid_target (client_id=${client.client_id}, resource=${reqResource})`);
        await audit.log({
          event: 'oauth_token',
          client_id: client.client_id,
          decision: 'denied_policy',
          params_summary: { grant_type: grantType || null, resource: reqResource.slice(0, 160) },
          error: 'invalid_target',
        });
        sendJson(res, 400, { error: 'invalid_target', error_description: 'unsupported resource parameter' });
        return true;
      }

      if (grantType === 'authorization_code') {
        const rawCode = params.get('code') || '';
        const redirectUri = params.get('redirect_uri') || '';
        const codeVerifier = params.get('code_verifier') || '';
        const authCode = store.consumeAuthCode(rawCode);
        if (!authCode || authCode.client_id !== client.client_id) {
          logLine(`[oauth] token rejected: unknown_or_expired_code (client_id=${client.client_id})`);
          await audit.log({
            event: 'oauth_token',
            client_id: client.client_id,
            decision: 'denied_policy',
            params_summary: { grant_type: 'authorization_code' },
            error: 'unknown_code',
          });
          sendJson(res, 400, { error: 'invalid_grant' });
          return true;
        }
        if (redirectUri && redirectUri !== authCode.redirect_uri) {
          logLine(`[oauth] token rejected: redirect_uri_mismatch (client_id=${client.client_id})`);
          await audit.log({
            event: 'oauth_token',
            client_id: client.client_id,
            decision: 'denied_policy',
            params_summary: { grant_type: 'authorization_code', redirect_uri: redirectUri.slice(0, 160) },
            error: 'redirect_uri_mismatch',
          });
          sendJson(res, 400, { error: 'invalid_grant' });
          return true;
        }
        if (!codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128) {
          logLine(`[oauth] token rejected: missing_verifier (client_id=${client.client_id})`);
          await audit.log({
            event: 'oauth_token',
            client_id: client.client_id,
            decision: 'denied_policy',
            params_summary: { grant_type: 'authorization_code' },
            error: 'missing_verifier',
          });
          sendJson(res, 400, { error: 'invalid_grant', error_description: 'code_verifier is required' });
          return true;
        }
        const computed = sha256Base64Url(codeVerifier);
        if (!timingSafeEqualStr(computed, authCode.code_challenge)) {
          logLine(`[oauth] token rejected: pkce_mismatch (client_id=${client.client_id})`);
          await audit.log({ event: 'oauth_token', client_id: client.client_id, decision: 'denied_policy', error: 'pkce_mismatch' });
          sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE verification failed' });
          return true;
        }

        const pair = await store.issueTokenPair({
          client_id: client.client_id,
          scope: authCode.scope,
          resource: resource,
          config,
        });
        logLine(`[oauth] token issued (authorization_code, client_id=${client.client_id})`);
        await audit.log({ event: 'oauth_token', client_id: client.client_id, decision: 'approved', params_summary: { grant_type: 'authorization_code', auth_method: creds.method } });
        sendJson(res, 200, pair);
        return true;
      }

      if (grantType === 'refresh_token') {
        const rt = params.get('refresh_token') || '';
        const result = await store.rotateRefreshToken(rt, client.client_id, config);
        if (result.error) {
          if (result.error === 'reuse_detected') {
            logLine(`[oauth] refresh reuse detected; revoked family ${result.family_id} (client_id=${client.client_id})`);
            await audit.log({
              event: 'oauth_refresh_reuse',
              client_id: client.client_id,
              decision: 'denied_policy',
              error: `refresh token replay detected; revoked family ${result.family_id}`,
            });
          } else {
            logLine(`[oauth] token rejected: refresh_failed (client_id=${client.client_id})`);
            await audit.log({
              event: 'oauth_token',
              client_id: client.client_id,
              decision: 'denied_policy',
              params_summary: { grant_type: 'refresh_token' },
              error: 'refresh_failed',
            });
          }
          sendJson(res, 400, { error: 'invalid_grant' });
          return true;
        }
        logLine(`[oauth] token rotated (refresh_token, client_id=${client.client_id})`);
        await audit.log({ event: 'oauth_token', client_id: client.client_id, decision: 'approved', params_summary: { grant_type: 'refresh_token' } });
        sendJson(res, 200, result.pair);
        return true;
      }

      logLine(`[oauth] token rejected: unsupported_grant_type (${grantType || 'missing'}, client_id=${client.client_id})`);
      await audit.log({
        event: 'oauth_token',
        client_id: client.client_id,
        decision: 'denied_policy',
        params_summary: { grant_type: grantType || null },
        error: 'unsupported_grant_type',
      });
      sendJson(res, 400, { error: 'unsupported_grant_type' });
      return true;
    }

    // RFC 7009 Token Revocation
    if (req.method === 'POST' && p === '/oauth/revoke') {
      try {
        const bodyText = await readBody(req);
        const params = new URLSearchParams(bodyText);
        const tok = params.get('token') || '';
        if (tok) await store.revokeToken(tok);
      } catch {
        // RFC 7009 recommends returning 200 even if token is invalid
      }
      res.writeHead(200, { 'Cache-Control': 'no-store' });
      res.end();
      return true;
    }

    return false;
  }

  /**
   * Validates Bearer access token on /mcp. On failure sends 401 with RFC 9728 WWW-Authenticate header.
   */
  function authenticateBearer(req, res) {
    const auth = String(req.headers.authorization || '');
    const challengeHeader = `Bearer resource_metadata="${issuer()}/.well-known/oauth-protected-resource/mcp"`;
    if (!auth.startsWith('Bearer ')) {
      sendJson(res, 401, { error: 'unauthorized' }, { 'WWW-Authenticate': challengeHeader });
      return null;
    }
    const token = auth.slice(7).trim();
    const record = store.verifyAccessToken(token, mcpResource());
    if (!record) {
      sendJson(res, 401, { error: 'invalid_token' }, { 'WWW-Authenticate': `${challengeHeader}, error="invalid_token"` });
      return null;
    }
    return record;
  }

  return { handleRequest, authenticateBearer };
}
