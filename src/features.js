import { randomUUID, randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { hashPassword, verifyPassword } from './security.js';
import { queueEmail } from './mail.js';
import { ensurePublicIdentity } from './public-identity.js';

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
    CREATE TABLE IF NOT EXISTS game_profiles (
      account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
      profile TEXT NOT NULL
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
      hash TEXT PRIMARY KEY, account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE, expires INTEGER NOT NULL, scopes TEXT NOT NULL DEFAULT 'identity'
    );
    CREATE TABLE IF NOT EXISTS oauth_refresh (
      hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      expires INTEGER NOT NULL, scopes TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS games (
      id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS action_tokens (
      hash TEXT PRIMARY KEY, account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE, purpose TEXT NOT NULL, expires INTEGER NOT NULL
    );
  `);
  const accessColumns = db.prepare('PRAGMA table_info(oauth_access)').all().map(c => c.name);
  if (!accessColumns.includes('scopes')) db.exec("ALTER TABLE oauth_access ADD COLUMN scopes TEXT NOT NULL DEFAULT 'identity'");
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
    let id = clean(body.id, 80);
    if (!id && Number.isSafeInteger(body.pid))
      id = get('SELECT account_id FROM public_identities WHERE pid=?',body.pid)?.account_id || '';
    if (!id && typeof body.friend_code === 'string') {
      const code = body.friend_code.toUpperCase().replace(/[^A-Z0-9]/g,'');
      id = get("SELECT account_id FROM public_identities WHERE replace(friend_code,'-','')=?",code)?.account_id || '';
    }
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
    if (result) {
      const identity = ensurePublicIdentity(db,id);
      const account = get('SELECT created_at FROM accounts WHERE id=?',id);
      const online = !!result.game;
      const profile = gameProfile(id);
      Object.assign(result, identity, { name:profile?.name || result.username, image:profile?.image || '',
        avatar:profile?.avatar || '', color:profile?.color || '',
        created_at:new Date(account.created_at).toISOString(),
        presence:{ status:online ? 1 : 0, app_field:'', app_id:'', app_detail:online ? result.game : '' } });
    }
    return result;
  }
  function gameProfile(id) {
    const row = get('SELECT profile FROM game_profiles WHERE account_id=?',id);
    return row ? JSON.parse(row.profile) : null;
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
    if (queueEmail(db, account.email, purpose, link.href, token, expires)) return;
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
    let path = url.pathname;
    const method = req.method;
    const friendByCode = path === '/api/friends' && method === 'POST';
    if (friendByCode) path = '/api/friends/request';
    if (path === '/api/friends/block' && method === 'POST') path = '/api/blocks/add';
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
    if (path === '/api/username-available' && method === 'GET') {
      const username = (url.searchParams.get('username') || '').trim();
      if (!/^[a-zA-Z0-9_-]{3,16}$/.test(username)) return reply({ available:false, reason:'invalid' });
      return reply(get('SELECT 1 FROM accounts WHERE username=?',username)
        ? { available:false, reason:'taken' } : { available:true });
    }
    if (path === '/api/names' && method === 'GET') {
      const names = Object.create(null);
      for (const raw of (url.searchParams.get('pids') || '').slice(0,4000).split(',')) {
        const pid = raw.trim();
        if (!/^\d{1,15}$/.test(pid)) continue;
        const row = get('SELECT a.username FROM public_identities p JOIN accounts a ON a.id=p.account_id WHERE p.pid=? AND a.disabled=0',Number(pid));
        if (row) names[pid] = { name:row.username };
      }
      return reply({ names });
    }
    if (path === '/api/username' && method === 'PUT') {
      const me = user(req), body = await readJson(req), username = clean(body.username,100);
      if (!/^[a-zA-Z0-9_-]{3,16}$/.test(username)) failure(400, 'Invalid username.');
      if (get('SELECT 1 FROM accounts WHERE username=? AND id<>?',username,me.id)) failure(409, 'Username already in use.');
      run('UPDATE accounts SET username=? WHERE id=?',username,me.id);
      const row = get('SELECT a.*,COALESCE(p.verified,0) verified,COALESCE(p.country,\'\') country FROM accounts a LEFT JOIN profiles p ON p.account_id=a.id WHERE a.id=?',me.id);
      const identity = ensurePublicIdentity(db,me.id);
      return reply({ account:{ id:row.id, username:row.username, email:row.email, ...identity,
        created_at:new Date(row.created_at).toISOString(), email_verified:!!row.verified,
        discord:'', discord_linked_at:'', isBooster:false, country:row.country,
        createdAt:new Date(row.created_at).toISOString() } });
    }
    if (path === '/api/profile' && method === 'GET') {
      const me = user(req);
      return reply({ profile:{ ...card(me.id), ...gameProfile(me.id) }, username:me.username });
    }
    if (path === '/api/profile' && ['PUT','POST'].includes(method)) {
      const me = user(req), body = await readJson(req, 1024*1024);
      const keys = ['name','image','mii','avatar','color'];
      if (keys.some(key => Object.hasOwn(body,key))) {
        const profile = {};
        for (const key of keys) {
          if (body[key] === undefined || body[key] === '') continue;
          if (typeof body[key] !== 'string') failure(400, 'Invalid profile.');
          profile[key] = body[key];
        }
        if ((profile.name?.length || 0) > 32 ||
            (profile.image && (profile.image.length > 700000 || !/^[A-Za-z0-9+/=\s]+$/.test(profile.image))) ||
            (profile.mii && (profile.mii.length > 16384 || !/^[A-Za-z0-9+/=\s]+$/.test(profile.mii))) ||
            (profile.color && !/^#[0-9a-f]{6}$/i.test(profile.color)) ||
            (profile.avatar && (profile.avatar.length > 200 || !/^[a-z0-9_./-]+$/i.test(profile.avatar) || profile.avatar.includes('..'))))
          failure(400, 'Invalid profile.');
        profile.updated_at = new Date().toISOString();
        run(`INSERT INTO game_profiles VALUES(?,?) ON CONFLICT(account_id)
          DO UPDATE SET profile=excluded.profile`,me.id,JSON.stringify(profile));
        return reply({ profile });
      }
      if (method === 'POST') failure(405, 'Method not allowed.');
      if (body.username !== undefined) {
        const username = clean(body.username, 25);
        if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) failure(400, 'Invalid username.');
        if (get('SELECT 1 FROM accounts WHERE username=? AND id<>?',username,me.id)) failure(409, 'Username already in use.');
        run('UPDATE accounts SET username=? WHERE id=?',username,me.id);
      }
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
      const requests = all('SELECT sender FROM requests WHERE recipient=?',me.id).map(x => card(x.sender,me.id));
      return reply({
        requests,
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
      if (friendByCode) return reply({ friend:card(peer,me.id), already:false });
      if (path === '/api/friends/accept') return reply({ friend:card(peer,me.id) });
      if (path === '/api/friends/favorite' && Number.isSafeInteger(body.pid))
        return reply({ pid:body.pid, favorite:body.favorite === true });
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
      const saves = all('SELECT title,length(data) bytes,updated_at FROM saves WHERE account_id=? ORDER BY title',user(req).id)
        .map(row => ({ ...row, titleId:row.title, size:row.bytes,
          name:get('SELECT title FROM games WHERE id=?',row.title)?.title || '',
          updatedAt:new Date(row.updated_at).toISOString() }));
      return reply({ saves, totalSize:saves.reduce((n,s) => n+s.size,0), limit:5*1024*1024,
        isBooster:false, eligible:true, reason:'', reasonCode:'', graceUntil:'' });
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
            run('DELETE FROM oauth_refresh WHERE account_id=?',id);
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
        run('DELETE FROM oauth_refresh WHERE account_id=?',action.account_id);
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
