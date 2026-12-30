import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const clientId = 'newtendo-emulator';
function challengeFor(verifier) {
  return createHash('sha256').update(verifier).digest('base64url');
}
async function tokenBody(req, readJson) {
  if (!req.headers['content-type']?.toLowerCase().startsWith('application/x-www-form-urlencoded'))
    return readJson(req);
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 8192) throw Object.assign(new Error('Request too large.'), { status: 413 });
    chunks.push(chunk);
  }
  const params = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
  if ([...params.keys()].some(key => params.getAll(key).length !== 1))
    throw Object.assign(new Error('Duplicate form field.'), { status: 400 });
  return Object.fromEntries(params);
}
export function createOAuth({ readJson, json, authenticated, issueAccess, issueRefresh, rotateRefresh, revokeRefresh, accessIdentity, revokeAccess, friendIdentities, publicIdentity, emulatorAccount, serveStatic }) {
  const codes = new Map();
  function validate(q) {
    if (q.get('client_id') !== clientId) return 'Unknown application.';
    let uri;
    try { uri = new URL(q.get('redirect_uri')); } catch { return 'Invalid redirect_uri.'; }
    if (uri.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(uri.hostname)
        || uri.username || uri.password || uri.hash || uri.search || uri.pathname !== '/callback')
      return 'A local /callback redirect is required.';
    if (q.get('response_type') !== 'code') return 'response_type must be code.';
    const scopes = (q.get('scope') || 'identity').split(/\s+/);
    if (!scopes.includes('identity') || scopes.some(s => !['identity','friends','social','activity','reports','game'].includes(s))) return 'Scope not allowed.';
    const challenge = q.get('code_challenge');
    if (challenge && (q.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(challenge)))
      return 'Invalid PKCE challenge.';
    return '';
  }
  return async function handleOAuth(req, res, url) {
    const path = url.pathname;
    if (path === '/api/oauth/authorize' && req.method === 'GET') {
      const error = validate(url.searchParams);
      if (error) return json(res, 400, { error }), true;
      serveStatic('/oauth.html', res);
      return true;
    }
    if (path === '/api/oauth/approve' && req.method === 'POST') {
      const account = authenticated(req);
      if (!account) return json(res, 401, { error: 'Sign in required.' }), true;
      const body = await readJson(req);
      const q = new URLSearchParams(body.params || '');
      const error = validate(q);
      if (error || !q.get('code_challenge'))
        return json(res, 400, { error: error || 'PKCE S256 required to authorize.' }), true;
      const now = Date.now();
      for (const [key, entry] of codes) if (entry.expires <= now) codes.delete(key);
      if (codes.size >= 10000) return json(res, 503, { error: 'Service busy.' }), true;
      const code = randomBytes(32).toString('base64url');
      codes.set(code, { id: account.id, redirect: q.get('redirect_uri'), challenge: q.get('code_challenge'),
        scopes: [...new Set((q.get('scope') || 'identity').split(/\s+/))].join(' '), expires: now + 120000 });
      const redirect = new URL(q.get('redirect_uri'));
      redirect.searchParams.set('code', code);
      if (q.has('state')) redirect.searchParams.set('state', q.get('state'));
      return json(res, 200, { redirect: redirect.href }), true;
    }
    if (path === '/api/oauth/userinfo' && req.method === 'GET') {
      const identity = accessIdentity(req);
      if (!identity) return json(res, 401, { error: 'invalid_token' }), true;
      const result = { sub: identity.id, scope: identity.scopes };
      if (identity.scopes.split(' ').includes('identity')) {
        const profile = publicIdentity(identity.id);
        Object.assign(result, { username: identity.username, pid: profile.pid, friend_code: profile.friend_code });
      }
      if (identity.scopes.split(' ').includes('friends')) result.friends = friendIdentities(identity.id);
      return json(res, 200, result), true;
    }
    if (path === '/api/oauth/revoke' && req.method === 'POST') {
      revokeAccess(req);
      if (req.headers['content-type']?.startsWith('application/json')) {
        const body = await readJson(req);
        revokeRefresh(body.refresh_token);
      }
      return json(res, 200, { ok: true }), true;
    }
    if (path === '/api/oauth/token' && req.method === 'POST') {
      const body = await tokenBody(req, readJson);
      if (body.grant_type === 'refresh_token') {
        const result = body.client_id === clientId && rotateRefresh(body.refresh_token);
        if (!result) return json(res, 400, { error: 'invalid_grant' }), true;
        const identity = accessIdentity({ headers: { authorization: 'Bearer ' + result.access_token } });
        return json(res, 200, { ...result, nex_token: result.access_token,
          account: identity ? emulatorAccount(identity.id) : null }), true;
      }
      const entry = codes.get(body.code);
      if (!entry || entry.expires <= Date.now() || body.grant_type !== 'authorization_code'
          || body.client_id !== clientId || body.redirect_uri !== entry.redirect
          || typeof body.code_verifier !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(body.code_verifier))
        return json(res, 400, { error: 'invalid_grant' }), true;
      const actual = Buffer.from(challengeFor(body.code_verifier));
      const expected = Buffer.from(entry.challenge);
      if (actual.length !== expected.length || !timingSafeEqual(actual, expected))
        return json(res, 400, { error: 'invalid_grant' }), true;
      codes.delete(body.code);
      const token = issueAccess(entry.id, entry.scopes);
      const account = emulatorAccount(entry.id);
      return json(res, 200, { access_token: token, refresh_token: issueRefresh(entry.id, entry.scopes),
        token_type: 'Bearer', expires_in: 3600, scope: entry.scopes, nex_token: token, account }), true;
    }
    return false;
  };
}
