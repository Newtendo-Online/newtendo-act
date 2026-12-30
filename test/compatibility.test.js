import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createAccountServer } from '../src/app.js';

test('identités publiques et demandes par code ami', async () => {
  const { server, closeDatabase } = createAccountServer({ databasePath: ':memory:' });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const call = (path, body, token, method = 'POST') => fetch(base + path, {
    method, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  try {
    const register = async name => (await call('/api/register', {
      username: name, email: name + '@example.com', password: 'testing-password-123'
    })).json();
    const a = await register('PlayerOne'), b = await register('PlayerTwo');
    assert.ok(Number.isSafeInteger(a.account.pid));
    assert.match(a.account.friend_code, /^SW-\d{4}-\d{4}-\d{4}$/);
    assert.equal(a.account.email_verified, false);
    const me = await (await call('/api/me', null, a.token, 'GET')).json();
    assert.equal(me.account.pid, a.account.pid);
    const request = await (await call('/api/friends', { friend_code: b.account.friend_code }, a.token)).json();
    assert.equal(request.friend.pid, b.account.pid);
    const pending = await (await call('/api/friends', null, b.token, 'GET')).json();
    assert.equal(pending.requests[0].pid, a.account.pid);
    const accepted = await (await call('/api/friends/accept', { pid: a.account.pid }, b.token)).json();
    assert.equal(accepted.friend.pid, a.account.pid);
    const favorite = await (await call('/api/friends/favorite', { pid: a.account.pid, favorite: true }, b.token)).json();
    assert.deepEqual(favorite, { pid: a.account.pid, favorite: true });
    const renamed = await call('/api/username', { username:'PlayerThree' }, a.token, 'PUT');
    assert.equal(renamed.status, 200);
    assert.equal((await renamed.json()).account.username, 'PlayerThree');
    const names = await (await call('/api/names?pids=' + a.account.pid, null, null, 'GET')).json();
    assert.equal(names.names[a.account.pid].name, 'PlayerThree');
    const profile = await call('/api/profile', { name:'ConsoleName', color:'#123abc' }, a.token, 'PUT');
    assert.equal(profile.status, 200);
    const loadedProfile = await (await call('/api/profile', null, a.token, 'GET')).json();
    assert.equal(loadedProfile.profile.name, 'ConsoleName');
    const title = '0100152000022000', url = base + '/api/save/' + title;
    const headers = { Authorization:'Bearer ' + a.token };
    assert.equal((await fetch(url, { headers })).status, 204);
    const data = Buffer.alloc(8192, 42);
    assert.equal((await fetch(url, { method:'PUT', headers, body:data })).status, 200);
    assert.deepEqual(Buffer.from(await (await fetch(url, { headers })).arrayBuffer()), data);
    const info = await (await fetch(url + '/info', { headers })).json();
    assert.equal(info.size, data.length);
    const kept = await (await fetch(url, { method:'PUT', headers, body:Buffer.alloc(10) })).json();
    assert.equal(kept.kept, true);
  } finally {
    await new Promise(resolve => server.close(resolve));
    closeDatabase();
  }
});
