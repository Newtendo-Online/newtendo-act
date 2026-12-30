import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import { createAccountServer } from '../src/app.js';

test('game tokens, private verification and managed content', async () => {
  const keys = ['NEWTENDO_GAME_SIGNING_KEY','NEWTENDO_SERVICE_KEY','NEWTENDO_GAME_AUDIENCES','NEWTENDO_ADMIN_KEY'];
  const previous = Object.fromEntries(keys.map(k => [k,process.env[k]]));
  for (const key of keys) process.env[key] = randomBytes(32).toString('hex');
  process.env.NEWTENDO_GAME_AUDIENCES = 'test-game,other-game';
  const { server, closeDatabase } = createAccountServer({ databasePath:':memory:' });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const call = (path, method, body, headers = {}) => fetch(base+path,{ method,
    headers:{ ...(body ? {'Content-Type':'application/json'} : {}), ...headers },
    body:body ? JSON.stringify(body) : undefined });
  try {
    const account = await (await call('/api/register','POST',{ username:'PlayerOne',
      email:'player@example.com', password:'test-password-123' })).json();
    const bearer = { Authorization:'Bearer '+account.token };
    const token = (await (await call('/api/game/token','POST',{ audience:'test-game' },bearer)).json()).token;
    assert.ok(token);
    assert.equal((await call('/internal/game/verify','POST',{ token, audience:'test-game' })).status,403);
    const service = { 'X-Service-Key':process.env.NEWTENDO_SERVICE_KEY };
    assert.equal((await call('/internal/game/verify','POST',{ token, audience:'test-game' },service)).status,200);
    assert.equal((await call('/internal/game/verify','POST',{ token, audience:'other-game' },service)).status,401);
    assert.equal((await call('/internal/game/verify','POST',{ token:token+'x', audience:'test-game' },service)).status,401);
    const content = { kind:'bcat', title:'test-game', data:Buffer.from('test data').toString('base64') };
    assert.equal((await call('/api/admin/content','POST',content)).status,403);
    assert.equal((await call('/api/admin/content','POST',content,{ 'X-Admin-Key':process.env.NEWTENDO_ADMIN_KEY })).status,200);
    const response = await fetch(base+'/api/content/bcat/test-game');
    assert.equal(await response.text(),'test data');
    assert.equal((await fetch(base+'/api/content/bcat/test-game',{ headers:{ 'If-None-Match':response.headers.get('etag') } })).status,304);
  } finally {
    await new Promise(resolve => server.close(resolve)); closeDatabase();
    for (const key of keys) if (previous[key] === undefined) delete process.env[key]; else process.env[key] = previous[key];
  }
});
