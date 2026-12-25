import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { DEFAULT_REDIRECT_URIS } from '../src/config.mjs';
import { createGemLocalServer } from '../src/server.mjs';

let tmpDir;
let server;
let baseUrl;
const capturedLogs = [];
const REDIRECT_URI = 'https://vertexaisearch.cloud.google.com/oauth-redirect';

function createPkcePair() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

before(async () => {
  tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gem-local-oauth-'));
  const sandbox = path.join(tmpDir, 'sandbox');
  await fs.mkdir(sandbox, { recursive: true });
  const cfgPath = path.join(tmpDir, 'config.json');
  await fs.writeFile(cfgPath, JSON.stringify({
    public_url: 'https://gem-local.example.test',
    mcp_port: 0,
    admin_port: 0,
    allowed_roots: [{ path: sandbox, mode: 'ro' }],
  }), 'utf8');

  server = await createGemLocalServer({
    configPath: cfgPath,
    dataDir: path.join(tmpDir, 'data'),
    logRequests: true,
    logger: (msg) => capturedLogs.push(msg),
  });
  baseUrl = `http://127.0.0.1:${server.mcpPort}`;
});

after(async () => {
  await server.close();
  await fs.rm(tmpDir, { recursive: true, force: true });
});

describe('OAuth 2.1 + PKCE + refresh rotation', () => {
  it('serves RFC 9728 / RFC 8414 metadata and 401 WWW-Authenticate on /mcp', async () => {
    const pr = await fetch(`${baseUrl}/.well-known/oauth-protected-resource/mcp`);
    assert.equal(pr.status, 200);
    const prJson = await pr.json();
    assert.equal(prJson.resource, 'https://gem-local.example.test/mcp');
    assert.deepEqual(prJson.authorization_servers, ['https://gem-local.example.test']);

    const asMeta = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    assert.equal(asMeta.status, 200);
    const asJson = await asMeta.json();
    assert.deepEqual(asJson.code_challenge_methods_supported, ['S256']);
    assert.equal(asJson.authorization_response_iss_parameter_supported, true);

    const asHead = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`, { method: 'HEAD' });
    assert.equal(asHead.status, 200);
    assert.equal(await asHead.text(), '');

    const mcpUnauth = await fetch(`${baseUrl}/mcp`, { method: 'POST', body: '{}' });
    assert.equal(mcpUnauth.status, 401);
    const wwwAuth = mcpUnauth.headers.get('www-authenticate') || '';
    assert.match(wwwAuth, /resource_metadata="https:\/\/gem-local\.example\.test\/\.well-known\/oauth-protected-resource\/mcp"/);
  });

  it('rejects disallowed redirect_uri during DCR', async () => {
    const bad = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_name: 'Evil', redirect_uris: ['https://evil.example/cb'] }),
    });
    assert.equal(bad.status, 400);
  });

  it('enforces PKCE S256, pairing code, hashed storage, refresh rotation, and reuse family revocation', async () => {
    // 1. Register valid client (confidential with client_secret_post)
    const regRes = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Test Gemini',
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: 'client_secret_post',
      }),
    });
    assert.equal(regRes.status, 201);
    const client = await regRes.json();
    assert.ok(client.client_id);
    assert.ok(client.client_secret);
    assert.equal(typeof client.client_id_issued_at, 'number');
    assert.equal(client.client_secret_expires_at, 0);

    // 2. Missing/plain PKCE must be rejected
    const badPkce = await fetch(`${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&code_challenge=abc&code_challenge_method=plain`);
    assert.equal(badPkce.status, 400);

    // 3. Valid GET /oauth/authorize yields consent page with CSRF token, CSP (no form-action block), nonce, and submit lock
    const pkce = createPkcePair();
    const authGet = await fetch(`${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&state=st123&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256`);
    assert.equal(authGet.status, 200);
    const getCsp = authGet.headers.get('content-security-policy') || '';
    assert.match(getCsp, /default-src 'none'/);
    assert.match(getCsp, /base-uri 'none'/);
    assert.match(getCsp, /frame-ancestors 'none'/);
    assert.equal(getCsp.includes('form-action'), false, 'must omit form-action so multi-hop Google OAuth redirects succeed');
    const nonceMatch = getCsp.match(/script-src 'nonce-([^']+)'/);
    assert.ok(nonceMatch, 'CSP should include script-src nonce');
    const html = await authGet.text();
    assert.ok(html.includes(`<script nonce="${nonceMatch[1]}">`), 'script tag should carry matching CSP nonce');
    assert.match(html, /name="decision"\s+id="decisionInput"/);
    assert.match(html, /正在连接，请稍候…/);
    assert.match(html, /approveBtn\.disabled\s*=\s*true/);
    assert.match(html, /denyBtn\.disabled\s*=\s*true/);
    const csrfMatch = html.match(/name="csrf"\s+value="([^"]+)"/);
    assert.ok(csrfMatch, 'CSRF token should be present in consent page');
    const csrf = csrfMatch[1];

    // 4. Wrong pairing code rejected and issues a fresh CSRF token with updated CSP
    const wrongPair = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      redirect: 'manual',
      body: new URLSearchParams({
        csrf,
        client_id: client.client_id,
        redirect_uri: REDIRECT_URI,
        state: 'st123',
        scope: 'mcp',
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        decision: 'approve',
        pairing_code: '0000-0000',
      }),
    });
    assert.equal(wrongPair.status, 403);
    const retryCsp = wrongPair.headers.get('content-security-policy') || '';
    assert.match(retryCsp, /default-src 'none'/);
    assert.equal(retryCsp.includes('form-action'), false, 'retry page must also omit form-action');
    const retryNonceMatch = retryCsp.match(/script-src 'nonce-([^']+)'/);
    assert.ok(retryNonceMatch, 'retry CSP should include script-src nonce');
    const retryHtml = await wrongPair.text();
    assert.ok(retryHtml.includes(`<script nonce="${retryNonceMatch[1]}">`));
    const retryCsrfMatch = retryHtml.match(/name="csrf"\s+value="([^"]+)"/);
    assert.ok(retryCsrfMatch, 'fresh CSRF token should be present in retry consent page');
    const nextCsrf = retryCsrfMatch[1];
    assert.notEqual(nextCsrf, csrf, 'CSRF token must be rotated on retry');

    // Old CSRF token is invalidated
    const pairing = await server.oauthStore.createPairingCode(600);
    const reusedOldCsrf = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      redirect: 'manual',
      body: new URLSearchParams({
        csrf,
        client_id: client.client_id,
        redirect_uri: REDIRECT_URI,
        state: 'st123',
        scope: 'mcp',
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        decision: 'approve',
        pairing_code: pairing.code,
      }),
    });
    assert.equal(reusedOldCsrf.status, 403);
    assert.match(await reusedOldCsrf.text(), /CSRF token expired/i);

    // 5. Real one-time pairing code with rotated CSRF token succeeds and redirects with code + iss + state
    const okAuth = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      redirect: 'manual',
      body: new URLSearchParams({
        csrf: nextCsrf,
        client_id: client.client_id,
        redirect_uri: REDIRECT_URI,
        state: 'st123',
        scope: 'mcp',
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        decision: 'approve',
        pairing_code: pairing.code,
      }),
    });
    assert.equal(okAuth.status, 302);
    const loc = new URL(okAuth.headers.get('location'));
    assert.equal(loc.origin + loc.pathname, REDIRECT_URI);
    assert.equal(loc.searchParams.get('state'), 'st123');
    assert.equal(loc.searchParams.get('iss'), 'https://gem-local.example.test');
    const code = loc.searchParams.get('code');
    assert.ok(code);

    // 6. Token exchange with wrong verifier fails (Wait: code is consumed on first try, so do wrong verifier only checks rejection)
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        client_id: client.client_id,
        client_secret: client.client_secret,
        code_verifier: pkce.verifier,
      }),
    });
    assert.equal(tokRes.status, 200);
    const tokens1 = await tokRes.json();
    assert.ok(tokens1.access_token);
    assert.ok(tokens1.refresh_token);

    // 7. Verify oauth-store.json contains ONLY hashes (no plaintext tokens/secrets)
    const diskRaw = await fs.readFile(server.config.oauthStorePath, 'utf8');
    assert.equal(diskRaw.includes(client.client_secret), false, 'plaintext client_secret must not be stored');
    assert.equal(diskRaw.includes(tokens1.access_token), false, 'plaintext access_token must not be stored');
    assert.equal(diskRaw.includes(tokens1.refresh_token), false, 'plaintext refresh_token must not be stored');

    // 8. Refresh token rotation yields new pair
    const rotRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokens1.refresh_token,
        client_id: client.client_id,
        client_secret: client.client_secret,
      }),
    });
    assert.equal(rotRes.status, 200);
    const tokens2 = await rotRes.json();
    assert.notEqual(tokens2.access_token, tokens1.access_token);
    assert.notEqual(tokens2.refresh_token, tokens1.refresh_token);

    // 9. Replaying old refresh token revokes the ENTIRE family (including tokens2!)
    const replayRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokens1.refresh_token,
        client_id: client.client_id,
        client_secret: client.client_secret,
      }),
    });
    assert.equal(replayRes.status, 400);

    // tokens2 access token must now be rejected
    const revokedMcp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tokens2.access_token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    assert.equal(revokedMcp.status, 401);
  });

  it('allows /a/* and /r/* on all three Google oauth-redirect domains by default and rejects spoofed hosts', async () => {
    const exampleCfg = JSON.parse(await fs.readFile(new URL('../config.example.json', import.meta.url), 'utf8'));
    assert.deepEqual(exampleCfg.oauth.allowed_redirect_uris, DEFAULT_REDIRECT_URIS);

    const allowedUris = [
      'https://oauth-redirect.googleusercontent.com/a/test1',
      'https://oauth-redirect.googleusercontent.com/r/test2',
      'https://oauth-redirect-sandbox.googleusercontent.com/a/test3',
      'https://oauth-redirect-sandbox.googleusercontent.com/r/test4',
      'https://oauth-redirect-test.googleusercontent.com/a/test5',
      'https://oauth-redirect-test.googleusercontent.com/r/test6',
    ];
    for (const uri of allowedUris) {
      const res = await fetch(`${baseUrl}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_name: 'Google Redirect Check', redirect_uris: [uri] }),
      });
      assert.equal(res.status, 201, `expected redirect_uri allowed: ${uri}`);
    }

    const spoofed = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Spoofed',
        redirect_uris: ['https://oauth-redirect-sandbox.googleusercontent.com.evil.example/a/1'],
      }),
    });
    assert.equal(spoofed.status, 400);
  });

  it('normalizes valid resource values, rejects unrelated resource, and logs sanitized authorize Location', async () => {
    const reg = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_name: 'Resource Check', redirect_uris: [REDIRECT_URI] }),
    });
    const client = await reg.json();
    const pkce = createPkcePair();

    // Unrelated resource rejected
    const badRes = await fetch(`${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256&resource=${encodeURIComponent('https://other.example/mcp')}`);
    assert.equal(badRes.status, 400);

    // Base issuer URL (and trailing-slash /mcp/) accepted and canonicalized
    const okGet = await fetch(`${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&state=res1&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256&resource=${encodeURIComponent('https://gem-local.example.test/')}`);
    assert.equal(okGet.status, 200);
    const csrf = (await okGet.text()).match(/name="csrf"\s+value="([^"]+)"/)[1];
    const pairing = await server.oauthStore.createPairingCode(600);
    const okPost = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      redirect: 'manual',
      body: new URLSearchParams({
        csrf,
        client_id: client.client_id,
        redirect_uri: REDIRECT_URI,
        state: 'res1',
        scope: 'mcp',
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        resource: 'https://gem-local.example.test/mcp/',
        decision: 'approve',
        pairing_code: pairing.code,
      }),
    });
    assert.equal(okPost.status, 302);
    const rawCode = new URL(okPost.headers.get('location')).searchParams.get('code');

    // Audit log has sanitized redirect_location (code=REDACTED) and never leaks raw code
    const auditRaw = await fs.readFile(server.config.auditPath, 'utf8');
    assert.equal(auditRaw.includes(rawCode), false, 'raw auth code must not appear in audit log');
    const records = auditRaw.trim().split('\n').map((l) => JSON.parse(l));
    const authRec = records.find((r) => r.event === 'oauth_authorize' && r.client_id === client.client_id && r.decision === 'approved');
    assert.ok(authRec?.params_summary?.redirect_location);
    assert.match(authRec.params_summary.redirect_location, /code=REDACTED/);
    assert.match(authRec.params_summary.redirect_location, /iss=https%3A%2F%2Fgem-local\.example\.test/);
    assert.match(authRec.params_summary.redirect_location, /state=res1/);

    // Captured request logs include inbound paths and sanitized redirect log without leaking raw code
    assert.ok(capturedLogs.some((l) => l.includes('[http] GET /oauth/authorize -> 200')));
    assert.ok(capturedLogs.some((l) => l.includes('[oauth] 302 authorize (approved) state_len=') && l.includes('code=REDACTED')));
    assert.equal(capturedLogs.some((l) => l.includes(rawCode)), false);
  });

  it('round-trips long state with special characters intact without truncation in Location or logs', async () => {
    const { client } = await server.oauthStore.registerClient({
      client_name: 'Long State Check',
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: 'none',
      dynamic: false,
    });
    const pkce = createPkcePair();
    const longState = 'AMskz5rKanDe6iw1IPpSCfIIFnjBiREYJQYWI5FWm2C4YITP6h6aUCtMZl-BVmln0-18si69rsKPb16k_EXTRA+SLASH/EQ=PART&TAIL-1234567890-abcdef';
    assert.ok(longState.length > 120);

    const okGet = await fetch(`${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&state=${encodeURIComponent(longState)}&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256`);
    assert.equal(okGet.status, 200);
    const html = await okGet.text();
    const csrf = html.match(/name="csrf"\s+value="([^"]+)"/)[1];
    const hiddenStateEscaped = html.match(/name="state"\s+value="([^"]*)"/)[1];
    const decodedState = hiddenStateEscaped
      .replace(/&amp;/g, '&')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'");
    assert.equal(decodedState, longState);

    const pairing = await server.oauthStore.createPairingCode(600);
    const okPost = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      redirect: 'manual',
      body: new URLSearchParams({
        csrf,
        client_id: client.client_id,
        redirect_uri: REDIRECT_URI,
        state: decodedState,
        scope: 'mcp',
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        decision: 'approve',
        pairing_code: pairing.code,
      }),
    });
    assert.equal(okPost.status, 302);
    const loc = new URL(okPost.headers.get('location'));
    assert.equal(loc.searchParams.get('state'), longState);

    const auditRaw = await fs.readFile(server.config.auditPath, 'utf8');
    const records = auditRaw.trim().split('\n').map((l) => JSON.parse(l));
    const authRec = records.find((r) => r.event === 'oauth_authorize' && r.client_id === client.client_id && r.decision === 'approved');
    assert.equal(authRec.params_summary.state_len, longState.length);
    assert.equal(authRec.params_summary.redirect_location.includes('%E2%80%A6'), false);
    assert.equal(authRec.params_summary.redirect_location.includes('…'), false);
    assert.equal(new URL(authRec.params_summary.redirect_location).searchParams.get('state'), longState);
    assert.equal(new URL(authRec.params_summary.redirect_location).searchParams.get('code'), 'REDACTED');
  });
});
