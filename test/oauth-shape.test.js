import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, randomBytes } from 'node:crypto';
import { createAccountServer } from '../src/app.js';

test('emulator OAuth returns stable public identity and accepts form exchange', async () => {
  const { server, closeDatabase } = createAccountServer({ databasePath:':memory:' });
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const post = (path, body, token) => fetch(base+path,{ method:'POST', headers:{
    'Content-Type':'application/json', ...(token ? { Authorization:'Bearer '+token } : {}) }, body:JSON.stringify(body) });
  try {
    const account = await (await post('/api/register',{ username:'PlayerOne', email:'player@example.com', password:'test-password-123' })).json();
    const verifier = randomBytes(32).toString('base64url');
    const params = new URLSearchParams({ client_id:'newtendo-emulator', response_type:'code', scope:'identity friends',
      redirect_uri:'http://127.0.0.1:8765/callback', code_challenge_method:'S256',
      code_challenge:createHash('sha256').update(verifier).digest('base64url'), state:'test' });
    const approval = await (await post('/api/oauth/approve',{ params:params.toString() },account.token)).json();
    const code = new URL(approval.redirect).searchParams.get('code');
    const response = await fetch(base+'/api/oauth/token',{ method:'POST', body:new URLSearchParams({
      grant_type:'authorization_code', client_id:'newtendo-emulator', redirect_uri:params.get('redirect_uri'),
      code, code_verifier:verifier }) });
    assert.equal(response.status,200);
    const tokens = await response.json();
    assert.equal(tokens.nex_token,tokens.access_token);
    assert.equal(typeof tokens.account.pid,'number');
    assert.match(tokens.account.friend_code,/^SW-\d{4}-\d{4}-\d{4}$/);
    assert.equal(tokens.account.email,'player@example.com');
    assert.equal(tokens.account.password_hash,undefined);
    const info = await (await fetch(base+'/api/oauth/userinfo',{ headers:{ Authorization:'Bearer '+tokens.access_token } })).json();
    assert.equal(info.pid,tokens.account.pid);
    assert.equal(info.friend_code,tokens.account.friend_code);
    assert.equal(info.scope,'identity friends');
  } finally { await new Promise(resolve => server.close(resolve)); closeDatabase(); }
});
