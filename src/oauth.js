import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const clientId = 'newtendo-emulator';
function challengeFor(verifier) {
  return createHash('sha256').update(verifier).digest('base64url');
}
export function createOAuth({ readJson, json, authenticated, issueAccess, accessIdentity, serveStatic }) {
  const codes = new Map();
  function validate(q) {
    if (q.get('client_id') !== clientId) return 'Unknown application.';
    let uri;
    try { uri = new URL(q.get('redirect_uri')); } catch { return 'Invalid redirect_uri.'; }
    if (uri.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(uri.hostname)
        || uri.username || uri.password || uri.hash) return 'Local redirect required.';
    if (q.get('response_type') !== 'code') return 'response_type must be code.';
    if ((q.get('scope') || 'identity') !== 'identity') return 'Scope not allowed.';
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
      codes.set(code, { id: account.id, redirect: q.get('redirect_uri'), challenge: q.get('code_challenge'), expires: now + 120000 });
      const redirect = new URL(q.get('redirect_uri'));
      redirect.searchParams.set('code', code);
      if (q.has('state')) redirect.searchParams.set('state', q.get('state'));
      return json(res, 200, { redirect: redirect.href }), true;
    }
    if (path === '/api/oauth/userinfo' && req.method === 'GET') {
      const identity = accessIdentity(req);
      if (!identity) return json(res, 401, { error: 'invalid_token' }), true;
      return json(res, 200, { sub: identity.id, username: identity.username }), true;
    }
    if (path === '/api/oauth/token' && req.method === 'POST') {
      const body = await readJson(req);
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
      const token = issueAccess(entry.id);
      return json(res, 200, { access_token: token, token_type: 'Bearer', expires_in: 3600, scope: 'identity' }), true;
    }
    return false;
  };
}
