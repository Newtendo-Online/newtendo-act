import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createAccountServer } from '../src/app.js';

test('registration requires a chosen username that can be changed', async () => {
  const { server, closeDatabase } = createAccountServer({ databasePath: ':memory:' });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const send = (path, method, body, token) => fetch(base + path, { method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body) });
  try {
    const missing = await send('/api/register', 'POST', { email: 'player@example.com', password: 'test-password-123' });
    assert.equal(missing.status, 400);
    const response = await send('/api/register', 'POST', { username: 'ChosenPlayer', email: 'player@example.com', password: 'test-password-123' });
    assert.equal(response.status, 201);
    const { account, token } = await response.json();
    assert.equal(account.username, 'ChosenPlayer');
    const profile = await send('/api/profile', 'PUT', { username: 'MyPlayer' }, token);
    assert.equal(profile.status, 200);
    assert.equal((await profile.json()).profile.username, 'MyPlayer');
    assert.equal((await send('/api/login', 'POST', { login: 'player@example.com', password: 'test-password-123' })).status, 200);
  } finally {
    await new Promise(resolve => server.close(resolve));
    closeDatabase();
  }
});
