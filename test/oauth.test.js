import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createAccountServer } from '../src/app.js';

test('OAuth code PKCE usage unique', async () => {
  const { server, closeDatabase } = createAccountServer({ databasePath: ':memory:' });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const post = (path, body, token) => fetch(base + path, { method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body) });
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const params = new URLSearchParams({ client_id: 'newtendo-emulator',
    redirect_uri: 'http://127.0.0.1:8765/callback', response_type: 'code', scope: 'identity friends',
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256', state: 'test' });
  try {
    let r = await fetch(base + '/api/oauth/authorize?' + params);
    assert.equal(r.status, 200);
    assert.match(r.headers.get('content-type'), /text\/html/);
    r = await post('/api/register', { username: 'PlayerOne', email: 'player@example.com', password: 'test-password-123' });
    const player = await r.json();
    const { token } = player;
    r = await post('/api/register', { username:'FriendTwo',email:'friend@example.com',password:'test-password-456' });
    const friend = await r.json();
    await post('/api/friends/request',{ id:friend.account.id },token);
    await post('/api/friends/accept',{ id:player.account.id },friend.token);
    r = await post('/api/oauth/approve', { params: params.toString() }, token);
    assert.equal(r.status, 200);
    const redirect = new URL((await r.json()).redirect);
    assert.equal(redirect.searchParams.get('state'), 'test');
    const exchange = { grant_type: 'authorization_code', client_id: 'newtendo-emulator',
      redirect_uri: params.get('redirect_uri'), code: redirect.searchParams.get('code'), code_verifier: verifier };
    r = await post('/api/oauth/token', { ...exchange, code_verifier: 'x'.repeat(43) });
    assert.equal(r.status, 400);
    r = await post('/api/oauth/token', exchange);
    assert.equal(r.status, 200);
    const { access_token, refresh_token } = await r.json();
    assert.ok(access_token);
    assert.ok(refresh_token);
    const info = await fetch(base + '/api/oauth/userinfo',{ headers:{ Authorization:'Bearer ' + access_token } });
    assert.equal(info.status,200);
    assert.equal((await info.json()).friends[0].username,'FriendTwo');
    assert.equal((await fetch(base + '/api/me',{ headers:{ Authorization:'Bearer ' + access_token } })).status,401);
    const revoke = await fetch(base + '/api/oauth/revoke', { method:'POST', headers:{ Authorization:'Bearer ' + access_token } });
    assert.equal(revoke.status,200);
    assert.equal((await fetch(base + '/api/oauth/userinfo',{ headers:{ Authorization:'Bearer ' + access_token } })).status,401);
    const refresh = { grant_type:'refresh_token', client_id:'newtendo-emulator', refresh_token };
    const rotated = await post('/api/oauth/token', refresh);
    assert.equal(rotated.status,200);
    const next = await rotated.json();
    assert.notEqual(next.refresh_token,refresh_token);
    assert.equal((await post('/api/oauth/token',refresh)).status,400);
    assert.equal((await post('/api/oauth/revoke',{ refresh_token:next.refresh_token },next.access_token)).status,200);
    assert.equal((await post('/api/oauth/token',{ ...refresh, refresh_token:next.refresh_token })).status,400);
    r = await post('/api/oauth/token', exchange);
    assert.equal(r.status, 400);
  } finally {
    await new Promise(resolve => server.close(resolve));
    closeDatabase();
  }
});
