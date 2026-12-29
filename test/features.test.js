import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createAccountServer } from '../src/app.js';

test('relations, profil, sauvegardes et récupération', async () => {
  const dir = mkdtempSync(join(tmpdir(),'newtendo-test-'));
  process.env.NEWTENDO_OUTBOX = dir;
  process.env.NEWTENDO_ADMIN_KEY = 'test-admin-key';
  const { server, closeDatabase } = createAccountServer({ databasePath: ':memory:' });
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const call = async (path, method='GET', body, token, admin) => {
    const headers = {};
    if (body !== undefined) headers['Content-Type']='application/json';
    if (token) headers.Authorization='Bearer ' + token;
    if (admin) headers['X-Admin-Key']=admin;
    const r = await fetch(base+path,{ method,headers,body:body === undefined ? undefined : JSON.stringify(body) });
    return { status:r.status, body:await r.json() };
  };
  try {
    const a = (await call('/api/register','POST',{ username:'Alice',email:'alice@example.com',password:'password-alice-123' })).body;
    const b = (await call('/api/register','POST',{ username:'Bob',email:'bob@example.com',password:'password-bob-123' })).body;
    assert.equal((await call('/api/profile','PUT',{ bio:'Joue le soir',country:'FR' },a.token)).status,200);
    await call('/api/presence','PUT',{ game:'Demo' },a.token);
    let search = await call('/api/players?q=Alice','GET',undefined,b.token);
    assert.equal(search.body.players[0].game,'');
    await call('/api/friends/request','POST',{ id:b.account.id },a.token);
    assert.equal((await call('/api/friends','GET',undefined,b.token)).body.incoming.length,1);
    await call('/api/friends/accept','POST',{ id:a.account.id },b.token);
    let friends = await call('/api/friends','GET',undefined,b.token);
    assert.equal(friends.body.friends[0].game,'Demo');
    await call('/api/friends/favorite','POST',{ id:a.account.id,favorite:true },b.token);
    assert.equal((await call('/api/friends','GET',undefined,b.token)).body.friends[0].favorite,true);
    await call('/api/blocks/add','POST',{ id:a.account.id },b.token);
    assert.equal((await call('/api/friends/request','POST',{ id:b.account.id },a.token)).status,403);
    assert.equal((await call('/api/saves','PUT',{ title:'save1',data:Buffer.from('abc').toString('base64') },a.token)).status,200);
    assert.equal((await call('/api/save?title=save1','GET',undefined,a.token)).body.data,'YWJj');
    assert.equal((await call('/api/save?title=save1','GET',undefined,b.token)).status,404);
    await call('/api/history','POST',{ game:'Demo' },a.token);
    assert.equal((await call('/api/history','GET',undefined,a.token)).body.history.length,1);
    await call('/api/reports','POST',{ message:'Un problème de démonstration' },a.token);
    assert.equal((await call('/api/admin/stats')).status,403);
    assert.equal((await call('/api/admin/stats','GET',undefined,undefined,'test-admin-key')).body.accounts,2);
    await call('/api/email/verify-request','POST',{},a.token);
    let link = new URL(JSON.parse(readFileSync(join(dir,readdirSync(dir)[0]),'utf8')).link);
    assert.equal((await call('/api/email/verify','POST',{ token:link.searchParams.get('token') })).status,200);
    assert.equal((await call('/api/email/status','GET',undefined,a.token)).body.verified,true);
    await call('/api/email/forgot','POST',{ email:'alice@example.com' });
    const resetFile = readdirSync(dir).map(f => JSON.parse(readFileSync(join(dir,f),'utf8'))).find(x => x.purpose === 'reset');
    link = new URL(resetFile.link);
    assert.equal((await call('/api/email/reset','POST',{ token:link.searchParams.get('token'),password:'new-password-123' })).status,200);
    assert.equal((await call('/api/me','GET',undefined,a.token)).status,401);
    assert.equal((await call('/api/login','POST',{ login:'Alice',password:'new-password-123' })).status,200);
    assert.equal((await call('/api/admin/disable','POST',{ id:b.account.id,disabled:true },undefined,'test-admin-key')).status,200);
    assert.equal((await call('/api/me','GET',undefined,b.token)).status,401);
  } finally {
    await new Promise(resolve => server.close(resolve)); closeDatabase();
    rmSync(dir,{ recursive:true,force:true });
    delete process.env.NEWTENDO_OUTBOX; delete process.env.NEWTENDO_ADMIN_KEY;
  }
});
