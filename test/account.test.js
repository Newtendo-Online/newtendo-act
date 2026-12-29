import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createAccountServer } from '../src/app.js';

test('inscription, connexion et révocation', async () => {
  const { server, closeDatabase } = createAccountServer({ databasePath: ':memory:' });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const post = (path, body, token) => fetch(base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body)
  });
  const credentials = { username: 'PlayerOne', email: 'player@example.com', password: 'test-password-123' };
  try {
    let response = await post('/api/register', credentials);
    assert.equal(response.status, 201);
    const registered = await response.json();
    assert.equal(registered.account.username, 'PlayerOne');
    assert.equal(registered.account.password_hash, undefined);
    response = await post('/api/register', credentials);
    assert.equal(response.status, 409);
    response = await post('/api/login', { login: credentials.email, password: 'incorrect' });
    assert.equal(response.status, 401);
    response = await post('/api/login', { login: credentials.email, password: credentials.password });
    assert.equal(response.status, 200);
    const { token } = await response.json();
    response = await fetch(base + '/api/me', { headers: { Authorization: 'Bearer ' + token } });
    assert.equal(response.status, 200);
    response = await post('/api/logout', {}, token);
    assert.equal(response.status, 200);
    response = await fetch(base + '/api/me', { headers: { Authorization: 'Bearer ' + token } });
    assert.equal(response.status, 401);
    response = await fetch(base + '/api/me', { headers: { Authorization: 'Bearer ' + registered.token } });
    assert.equal(response.status, 200);
  } finally {
    await new Promise(resolve => server.close(resolve));
    closeDatabase();
  }
});
