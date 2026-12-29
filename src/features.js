import { randomUUID, randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { hashPassword, verifyPassword } from './security.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const clean = (value, max) => typeof value === 'string' ? value.trim().slice(0, max) : '';
const failure = (status, error) => { throw Object.assign(new Error(error), { status }); };

export function migrateFeatures(db) {
  const accountColumns = db.prepare('PRAGMA table_info(accounts)').all().map(c => c.name);
  if (!accountColumns.includes('disabled')) db.exec('ALTER TABLE accounts ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0');
  const columns = db.prepare('PRAGMA table_info(sessions)').all().map(c => c.name);
  if (!columns.includes('id')) db.exec('ALTER TABLE sessions ADD COLUMN id TEXT');
  if (!columns.includes('created_at')) db.exec('ALTER TABLE sessions ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0');
  db.exec(`
    UPDATE sessions SET id = lower(hex(randomblob(16))) WHERE id IS NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS session_ids ON sessions(id);
    CREATE TABLE IF NOT EXISTS profiles (
      account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
      bio TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '', verified INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS requests (
      sender TEXT REFERENCES accounts(id) ON DELETE CASCADE,
      recipient TEXT REFERENCES accounts(id) ON DELETE CASCADE, PRIMARY KEY(sender,recipient)
    );
    CREATE TABLE IF NOT EXISTS friends (
      owner TEXT REFERENCES accounts(id) ON DELETE CASCADE,
      peer TEXT REFERENCES accounts(id) ON DELETE CASCADE, favorite INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(owner,peer)
    );
    CREATE TABLE IF NOT EXISTS blocks (
      owner TEXT REFERENCES accounts(id) ON DELETE CASCADE,
      peer TEXT REFERENCES accounts(id) ON DELETE CASCADE, PRIMARY KEY(owner,peer)
    );
    CREATE TABLE IF NOT EXISTS presence (
      account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, game TEXT NOT NULL, updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS history (
      id TEXT PRIMARY KEY, account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE, game TEXT NOT NULL, played_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS saves (
      account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE, title TEXT NOT NULL, data BLOB NOT NULL,
      updated_at INTEGER NOT NULL, PRIMARY KEY(account_id,title)
    );
    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY, account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE,
      message TEXT NOT NULL, created_at INTEGER NOT NULL, resolved INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS oauth_access (
      hash TEXT PRIMARY KEY, account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE, expires INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS games (
      id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS action_tokens (
      hash TEXT PRIMARY KEY, account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE, purpose TEXT NOT NULL, expires INTEGER NOT NULL
    );
  `);
}

export function createFeatures({ db, json, readJson, authenticated, allowed }) {
  const get = (sql, ...args) => db.prepare(sql).get(...args);
  const all = (sql, ...args) => db.prepare(sql).all(...args);
  const run = (sql, ...args) => db.prepare(sql).run(...args);
  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try { const result = fn(); db.exec('COMMIT'); return result; }
    catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  function user(req) {
    const account = authenticated(req);
    if (!account) failure(401, 'Sign in required.');
    return account;
  }
  function peerId(body, owner) {
    const id = clean(body.id, 80);
    if (!id || id === owner || !get('SELECT id FROM accounts WHERE id=? AND disabled=0', id))
      failure(404, 'Account not found.');
    return id;
  }
  function blocked(a,b) {
    return !!get('SELECT 1 FROM blocks WHERE (owner=? AND peer=?) OR (owner=? AND peer=?)',a,b,b,a);
  }
  function card(id, viewer) {
    const result = get(`SELECT a.id,a.username,COALESCE(p.bio,'') bio,COALESCE(p.country,'') country,
      CASE WHEN s.updated_at > ? THEN s.game ELSE '' END game FROM accounts a
      LEFT JOIN profiles p ON p.account_id=a.id LEFT JOIN presence s ON s.account_id=a.id WHERE a.id=?`,Date.now()-90000,id) || null;
    if (result && viewer !== id && !get('SELECT 1 FROM friends WHERE owner=? AND peer=?',viewer || '',id)) result.game = '';
    return result;
  }
  function actionToken(account, purpose) {
    const token = randomBytes(32).toString('base64url');
    const expires = Date.now() + (purpose === 'verify' ? 86400000 : 1800000);
    run('DELETE FROM action_tokens WHERE account_id=? AND purpose=?',account.id,purpose);
    run('INSERT INTO action_tokens VALUES(?,?,?,?)',digest(token),account.id,purpose,expires);
    const dir = process.env.NEWTENDO_OUTBOX || 'data/outbox';
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const base = process.env.NEWTENDO_PUBLIC_URL || 'http://127.0.0.1:3000';
    const link = new URL('/action', base);
    link.searchParams.set('purpose', purpose);
    link.searchParams.set('token', token);
    writeFileSync(join(dir, randomUUID() + '.json'), JSON.stringify({
      to: account.email, purpose, link: link.href, createdAt: new Date().toISOString()
    }, null, 2), { mode: 0o600 });
  }
  function consumeAction(body, purpose) {
    const token = clean(body.token, 100);
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) failure(400, 'Invalid link.');
    const row = get('SELECT * FROM action_tokens WHERE hash=? AND purpose=? AND expires>?', digest(token),purpose,Date.now());
    if (!row) failure(400, 'Invalid or expired link.');
    return row;
  }
  function admin(req) {
    const key = process.env.NEWTENDO_ADMIN_KEY || '';
    const supplied = req.headers['x-admin-key'] || '';
    if (!key || !supplied || !timingSafeEqual(Buffer.from(digest(key)), Buffer.from(digest(supplied))))
      failure(403, 'Admin access denied.');
  }
  const handleFeatures = async function (req, res, url) {
    const path = url.pathname;
    const method = req.method;
    const reply = (value, status = 200) => (json(res, status, value), true);
    if (path === '/api/games' && method === 'GET')
      return reply({ games:all('SELECT * FROM games ORDER BY title') });
    if (path === '/api/account/delete' && method === 'POST') {
      const me = user(req), body = await readJson(req);
      if (typeof body.password !== 'string' || body.password.length > 128 ||
          !await verifyPassword(body.password,me.password_hash)) failure(401, 'Incorrect password.');
      run('DELETE FROM accounts WHERE id=?',me.id);
      return reply({ ok:true });
    }
    if (path === '/api/profile' && method === 'GET') return reply({ profile: card(user(req).id) });
    if (path === '/api/profile' && method === 'PUT') {
      const me = user(req), body = await readJson(req);
      const bio = clean(body.bio, 240), country = clean(body.country, 2).toUpperCase();
      if (country && !/^[A-Z]{2}$/.test(country)) failure(400, 'Invalid country code.');
      run(`INSERT INTO profiles(account_id,bio,country) VALUES(?,?,?)
        ON CONFLICT(account_id) DO UPDATE SET bio=excluded.bio,country=excluded.country`, me.id,bio,country);
      return reply({ profile: card(me.id,me.id) });
    }
    if (path === '/api/players' && method === 'GET') {
      const me = user(req), q = clean(url.searchParams.get('q'), 24);
      if (q.length < 2) return reply({ players: [] });
      const ids = all(`SELECT id FROM accounts WHERE id<>? AND disabled=0
        AND instr(lower(username),lower(?))>0 LIMIT 30`,me.id,q);
      return reply({ players: ids.filter(x => !blocked(me.id,x.id)).map(x => card(x.id,me.id)) });
    }
    if (path === '/api/friends' && method === 'GET') {
      const me = user(req);
      return reply({
        friends: all('SELECT peer,favorite FROM friends WHERE owner=?',me.id).map(x => ({ ...card(x.peer,me.id), favorite: !!x.favorite })),
        incoming: all('SELECT sender FROM requests WHERE recipient=?',me.id).map(x => card(x.sender,me.id)),
        outgoing: all('SELECT recipient FROM requests WHERE sender=?',me.id).map(x => card(x.recipient,me.id)),
        blocked: all('SELECT peer FROM blocks WHERE owner=?',me.id).map(x => card(x.peer,me.id))
      });
    }
    if (method === 'POST' && ['/api/friends/request','/api/friends/accept','/api/friends/decline',
        '/api/friends/remove','/api/friends/favorite','/api/blocks/add','/api/blocks/remove'].includes(path)) {
      const me = user(req), body = await readJson(req), peer = peerId(body,me.id);
      if (path === '/api/blocks/add') {
        transaction(() => {
          run('INSERT OR IGNORE INTO blocks VALUES(?,?)',me.id,peer);
          run('DELETE FROM friends WHERE (owner=? AND peer=?) OR (owner=? AND peer=?)',me.id,peer,peer,me.id);
          run('DELETE FROM requests WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?)',me.id,peer,peer,me.id);
        });
      } else if (path === '/api/blocks/remove') {
        run('DELETE FROM blocks WHERE owner=? AND peer=?',me.id,peer);
      } else {
        if (blocked(me.id,peer)) failure(403, 'Action unavailable.');
        if (path === '/api/friends/request') {
          if (get('SELECT 1 FROM friends WHERE owner=? AND peer=?',me.id,peer) ||
              get('SELECT 1 FROM requests WHERE sender=? AND recipient=?',peer,me.id))
            failure(409, 'Relationship or request already exists.');
          run('INSERT OR IGNORE INTO requests VALUES(?,?)',me.id,peer);
        }
        if (path === '/api/friends/accept') {
          transaction(() => {
            if (!get('SELECT 1 FROM requests WHERE sender=? AND recipient=?',peer,me.id)) failure(404, 'Request not found.');
            run('DELETE FROM requests WHERE sender=? AND recipient=?',peer,me.id);
            run('INSERT OR IGNORE INTO friends(owner,peer) VALUES(?,?),(?,?)',me.id,peer,peer,me.id);
          });
        }
        if (path === '/api/friends/decline')
          run('DELETE FROM requests WHERE sender=? AND recipient=?',peer,me.id);
        if (path === '/api/friends/remove')
          run('DELETE FROM friends WHERE (owner=? AND peer=?) OR (owner=? AND peer=?)',me.id,peer,peer,me.id);
        if (path === '/api/friends/favorite')
          run('UPDATE friends SET favorite=? WHERE owner=? AND peer=?',body.favorite === true ? 1 : 0,me.id,peer);
      }
      return reply({ ok: true });
    }
    if (path === '/api/presence' && method === 'PUT') {
      const me = user(req), body = await readJson(req), game = clean(body.game,80);
      if (!game) run('DELETE FROM presence WHERE account_id=?',me.id);
      else run(`INSERT INTO presence VALUES(?,?,?) ON CONFLICT(account_id)
        DO UPDATE SET game=excluded.game,updated_at=excluded.updated_at`,me.id,game,Date.now());
      return reply({ ok: true });
    }
    if (path === '/api/presence' && method === 'GET') {
      const me = user(req);
      return reply({ players: all(`SELECT a.id FROM friends f JOIN accounts a ON a.id=f.peer
        WHERE f.owner=? AND a.disabled=0`,me.id).map(x => card(x.id,me.id)).filter(x => x.game) });
    }
    if (path === '/api/history' && method === 'GET') {
      return reply({ history: all('SELECT id,game,played_at FROM history WHERE account_id=? ORDER BY played_at DESC LIMIT 100',user(req).id) });
    }
    if (path === '/api/history' && method === 'POST') {
      const me = user(req), body = await readJson(req), game = clean(body.game,80);
      if (!game) failure(400, 'Game required.');
      run('INSERT INTO history VALUES(?,?,?,?)',randomUUID(),me.id,game,Date.now());
      run('DELETE FROM history WHERE account_id=? AND id NOT IN (SELECT id FROM history WHERE account_id=? ORDER BY played_at DESC LIMIT 100)',me.id,me.id);
      return reply({ ok: true },201);
    }
    if (path === '/api/sessions' && method === 'GET') {
      const me = user(req);
      return reply({ sessions: all('SELECT id,created_at,expires_at,token_hash FROM sessions WHERE account_id=? AND expires_at>?',me.id,Date.now())
        .map(s => ({ id:s.id, createdAt:s.created_at, expiresAt:s.expires_at, current:s.token_hash === me.token_hash })) });
    }
    if (path === '/api/sessions/revoke' && method === 'POST') {
      const me = user(req), body = await readJson(req);
      run('DELETE FROM sessions WHERE account_id=? AND id=?',me.id,clean(body.id,80));
      return reply({ ok: true });
    }

    if (path === '/api/saves' && method === 'GET') {
      return reply({ saves: all('SELECT title,length(data) bytes,updated_at FROM saves WHERE account_id=? ORDER BY title',user(req).id) });
    }
    if (path === '/api/saves' && method === 'PUT') {
      const me = user(req), body = await readJson(req, 7*1024*1024), title = clean(body.title,80);
      if (!title || typeof body.data !== 'string' || body.data.length > 6990508 ||
          body.data.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(body.data))
        failure(400, 'Invalid title or base64 data.');
      const data = Buffer.from(body.data,'base64');
      if (data.toString('base64') !== body.data) failure(400, 'Invalid base64.');
      transaction(() => {
        const usage = get('SELECT COALESCE(sum(length(data)),0) n FROM saves WHERE account_id=? AND title<>?',me.id,title).n;
        if (usage + data.length > 5*1024*1024) failure(413, '5 MiB quota exceeded.');
        run(`INSERT INTO saves VALUES(?,?,?,?) ON CONFLICT(account_id,title)
          DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at`,me.id,title,data,Date.now());
      });
      return reply({ ok: true });
    }

    if (path === '/api/save' && (method === 'GET' || method === 'DELETE')) {
      const me = user(req), title = clean(url.searchParams.get('title'),80);
      const save = get('SELECT data FROM saves WHERE account_id=? AND title=?',me.id,title);
      if (!save) failure(404, 'Save not found.');
      if (method === 'DELETE') {
        run('DELETE FROM saves WHERE account_id=? AND title=?',me.id,title);
        return reply({ ok: true });
      }
      return reply({ title, data: Buffer.from(save.data).toString('base64') });
    }
    if (path === '/api/reports' && method === 'POST') {
      const me = user(req), body = await readJson(req), message = clean(body.message,2000);
      if (message.length < 10) failure(400, 'Describe the problem in at least 10 characters.');
      if (get('SELECT count(*) n FROM reports WHERE account_id=? AND created_at>?',me.id,Date.now()-3600000).n >= 5)
        failure(429, 'Report limit reached.');
      run('INSERT INTO reports(id,account_id,message,created_at) VALUES(?,?,?,?)',randomUUID(),me.id,message,Date.now());
      return reply({ ok:true },201);
    }
    if (path.startsWith('/api/admin/')) {
      admin(req);
      if (path === '/api/admin/stats' && method === 'GET')
        return reply({ accounts:get('SELECT count(*) n FROM accounts').n,
          online:get('SELECT count(*) n FROM presence WHERE updated_at>?',Date.now()-90000).n,
          openReports:get('SELECT count(*) n FROM reports WHERE resolved=0').n });
      if (path === '/api/admin/users' && method === 'GET')
        return reply({ users:all('SELECT id,username,email,disabled,created_at FROM accounts ORDER BY created_at DESC LIMIT 200') });
      if (path === '/api/admin/reports' && method === 'GET')
        return reply({ reports:all('SELECT * FROM reports ORDER BY created_at DESC LIMIT 200') });
      if (path === '/api/admin/games' && method === 'POST') {
        const body = await readJson(req), id = clean(body.id,64), title = clean(body.title,100);
        if (!/^[a-z0-9_-]+$/.test(id) || !title) failure(400, 'Invalid ID or title.');
        run(`INSERT INTO games VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title,description=excluded.description`,
          id,title,clean(body.description,500));
        return reply({ ok:true });
      }
      if (path === '/api/admin/games' && method === 'DELETE') {
        run('DELETE FROM games WHERE id=?',clean(url.searchParams.get('id'),64));
        return reply({ ok:true });
      }
      if (path === '/api/admin/resolve' && method === 'POST') {
        const body = await readJson(req);
        run('UPDATE reports SET resolved=1 WHERE id=?',clean(body.id,80));
        return reply({ ok:true });
      }
      if (path === '/api/admin/disable' && method === 'POST') {
        const body = await readJson(req), id = clean(body.id,80);
        if (!get('SELECT id FROM accounts WHERE id=?',id)) failure(404, 'Account not found.');
        transaction(() => {
          run('UPDATE accounts SET disabled=? WHERE id=?',body.disabled === true ? 1 : 0,id);
          if (body.disabled === true) {
            run('DELETE FROM sessions WHERE account_id=?',id);
            run('DELETE FROM oauth_access WHERE account_id=?',id);
            run('DELETE FROM presence WHERE account_id=?',id);
          }
        });
        return reply({ ok:true });
      }
    }
    if (path === '/api/email/verify-request' && method === 'POST') {
      actionToken(user(req),'verify');
      return reply({ ok:true });
    }
    if (path === '/api/email/forgot' && method === 'POST') {
      if (!allowed(req.socket.remoteAddress || 'unknown')) failure(429, 'Too many attempts.');
      const body = await readJson(req);
      const account = get('SELECT * FROM accounts WHERE email=? AND disabled=0',clean(body.email,254));
      if (account) actionToken(account,'reset');
      return reply({ ok:true });
    }
    if (path === '/api/email/verify' && method === 'POST') {
      const body = await readJson(req), action = consumeAction(body,'verify');
      transaction(() => {
        run('INSERT INTO profiles(account_id,verified) VALUES(?,1) ON CONFLICT(account_id) DO UPDATE SET verified=1',action.account_id);
        run('DELETE FROM action_tokens WHERE hash=?',action.hash);
      });
      return reply({ ok:true });
    }
    if (path === '/api/email/reset' && method === 'POST') {
      const body = await readJson(req), action = consumeAction(body,'reset');
      if (typeof body.password !== 'string' || body.password.length < 10 || body.password.length > 128)
        failure(400, 'Password must be 10 to 128 characters.');
      const hash = await hashPassword(body.password);
      transaction(() => {
        consumeAction(body,'reset');
        run('UPDATE accounts SET password_hash=? WHERE id=?',hash,action.account_id);
        run('DELETE FROM sessions WHERE account_id=?',action.account_id);
        run('DELETE FROM oauth_access WHERE account_id=?',action.account_id);
        run('DELETE FROM action_tokens WHERE account_id=?',action.account_id);
      });
      return reply({ ok:true });
    }
    if (path === '/api/email/status' && method === 'GET') {
      const me = user(req);
      return reply({ verified:!!get('SELECT 1 FROM profiles WHERE account_id=? AND verified=1',me.id) });
    }
    return false;
  };
  handleFeatures.notifyRegistration = account => actionToken(account, 'verify');
  return handleFeatures;
}
