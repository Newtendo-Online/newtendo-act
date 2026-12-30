import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, randomBytes } from 'node:crypto';
import { createAccountServer } from '../src/app.js';

test('emulator permissions are limited to consented features', async () => {
  const { server, closeDatabase } = createAccountServer({ databasePath: ':memory:' });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const call = (path, method, body, token) => fetch(base + path, { method,
    headers: { ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined });
  try {
    const account = await (await call('/api/register','POST', {
      username:'PlayerOne', email:'player@example.com', password:'test-password-123' })).json();
    const verifier = randomBytes(32).toString('base64url');
    const params = new URLSearchParams({ client_id:'newtendo-emulator', response_type:'code',
      redirect_uri:'http://127.0.0.1:8765/callback', scope:'identity friends social activity reports',
      code_challenge:createHash('sha256').update(verifier).digest('base64url'), code_challenge_method:'S256', state:'test' });
    const approval = await (await call('/api/oauth/approve','POST',{ params:params.toString() }, account.token)).json();
    const code = new URL(approval.redirect).searchParams.get('code');
    const token = (await (await call('/api/oauth/token','POST', { grant_type:'authorization_code',
      client_id:'newtendo-emulator', redirect_uri:params.get('redirect_uri'), code, code_verifier:verifier })).json()).access_token;
    assert.ok(token);
    assert.equal((await call('/api/friends','GET',null,token)).status,200);
    assert.equal((await call('/api/presence','PUT',{ game:'Test Game' },token)).status,200);
    assert.equal((await call('/api/history','POST',{ game:'Test Game' },token)).status,201);
    assert.equal((await call('/api/history','GET',null,token)).status,200);
    assert.equal((await call('/api/reports','POST',{ message:'A test issue report' },token)).status,201);
    assert.equal((await call('/api/profile','PUT',{ username:'Changed' },token)).status,401);
    assert.equal((await call('/api/account/delete','POST',{ password:'test-password-123' },token)).status,401);
  } finally {
    await new Promise(resolve => server.close(resolve));
    closeDatabase();
  }
});
