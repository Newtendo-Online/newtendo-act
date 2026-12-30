import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

const hash = value => createHash('sha256').update(value).digest('hex');
const same = (a, b) => typeof a === 'string' && typeof b === 'string' &&
  timingSafeEqual(Buffer.from(hash(a)), Buffer.from(hash(b)));
const validName = value => typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(value);
const failure = (status, error) => { throw Object.assign(new Error(error), { status }); };
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const header = encode({ alg: 'HS256', typ: 'JWT' });
const signature = (key, data) => createHmac('sha256', key).update(data).digest('base64url');

export function migrateGameServices(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS game_content (
    kind TEXT NOT NULL, title TEXT NOT NULL, data BLOB NOT NULL,
    sha256 TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(kind,title)
  );`);
}

export function createGameServices({ db, json, readJson, authenticated, accessIdentity }) {
  const get = (sql, ...args) => db.prepare(sql).get(...args);
  const all = (sql, ...args) => db.prepare(sql).all(...args);
  const run = (sql, ...args) => db.prepare(sql).run(...args);
  const kinds = ['bcat','cache'];
  const signingKey = () => {
    const key = process.env.NEWTENDO_GAME_SIGNING_KEY || '';
    if (Buffer.byteLength(key) < 32) failure(503, 'Game signing is not configured.');
    return key;
  };
  const audiences = () => (process.env.NEWTENDO_GAME_AUDIENCES || '').split(',').map(s => s.trim()).filter(validName);
  function requireAdmin(req) {
    const key = process.env.NEWTENDO_ADMIN_KEY || '';
    if (key.length < 32 || !same(key, req.headers['x-admin-key'])) failure(403, 'Admin access denied.');
  }
  function requireService(req) {
    const address = req.socket.remoteAddress;
    const key = process.env.NEWTENDO_SERVICE_KEY || '';
    if (!['127.0.0.1','::1','::ffff:127.0.0.1'].includes(address) ||
        key.length < 32 || !same(key, req.headers['x-service-key'])) failure(403, 'Service access denied.');
  }
  return async function handleGameServices(req, res, url) {
    const path = url.pathname;
    if (path === '/api/game/token' && req.method === 'POST') {
      const session = authenticated(req);
      const identity = session || accessIdentity(req);
      if (!identity || (!session && !identity.scopes.split(' ').includes('game'))) failure(401, 'Game permission required.');
      const body = await readJson(req);
      if (!validName(body.audience) || !audiences().includes(body.audience)) failure(400, 'Unknown game audience.');
      const now = Math.floor(Date.now()/1000);
      const payload = encode({ iss:'newtendo', sub:identity.id, aud:body.audience, iat:now, exp:now+300, jti:randomUUID() });
      const unsigned = header + '.' + payload;
      return json(res, 200, { token:unsigned + '.' + signature(signingKey(), unsigned), expires_in:300 }), true;
    }
    if (path === '/internal/game/verify' && req.method === 'POST') {
      requireService(req);
      const body = await readJson(req);
      if (!validName(body.audience) || !audiences().includes(body.audience) ||
          typeof body.token !== 'string' || body.token.length > 2048) failure(400, 'Invalid request.');
      const parts = body.token.split('.');
      if (parts.length !== 3 || parts[0] !== header ||
          !same(signature(signingKey(), parts[0]+'.'+parts[1]), parts[2])) failure(401, 'Invalid game token.');
      let claims;
      try { claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); }
      catch { failure(401, 'Invalid game token.'); }
      if (claims.iss !== 'newtendo' || claims.aud !== body.audience || !Number.isInteger(claims.exp) ||
          claims.exp <= Math.floor(Date.now()/1000) || typeof claims.sub !== 'string') failure(401, 'Invalid game token.');
      const account = get('SELECT id,username FROM accounts WHERE id=? AND disabled=0', claims.sub);
      if (!account) failure(401, 'Invalid game token.');
      return json(res, 200, { sub:account.id, username:account.username, audience:claims.aud, expires:claims.exp }), true;
    }
    if (path === '/api/content' && req.method === 'GET') {
      return json(res, 200, { content:all('SELECT kind,title,length(data) AS bytes,sha256,updated_at FROM game_content ORDER BY kind,title') }), true;
    }
    const match = /^\/api\/content\/(bcat|cache)\/([a-z0-9][a-z0-9_-]{0,63})$/.exec(path);
    if (match && req.method === 'GET') {
      const row = get('SELECT data,sha256 FROM game_content WHERE kind=? AND title=?', match[1], match[2]);
      if (!row) failure(404, 'Content not found.');
      const etag = '"' + row.sha256 + '"';
      if (req.headers['if-none-match'] === etag) { res.writeHead(304, { ETag:etag }); res.end(); return true; }
      res.writeHead(200, { 'Content-Type':'application/octet-stream', 'Content-Length':row.data.length,
        'X-Content-Type-Options':'nosniff', 'Content-Disposition':'attachment', ETag:etag,
        'Cache-Control':'public, max-age=60' });
      res.end(Buffer.from(row.data));
      return true;
    }
    if (path === '/api/admin/content' && ['POST','DELETE'].includes(req.method)) {
      requireAdmin(req);
      const body = await readJson(req, 6*1024*1024);
      if (!kinds.includes(body.kind) || !validName(body.title)) failure(400, 'Invalid content identifier.');
      if (req.method === 'DELETE') {
        run('DELETE FROM game_content WHERE kind=? AND title=?', body.kind, body.title);
        return json(res, 200, { ok:true }), true;
      }
      if (typeof body.data !== 'string' || body.data.length > 5592408) failure(400, 'Invalid content.');
      const data = Buffer.from(body.data, 'base64');
      if (!data.length || data.length > 4*1024*1024 || data.toString('base64') !== body.data) failure(400, 'Invalid base64 content.');
      const sha256 = hash(data);
      run(`INSERT INTO game_content VALUES(?,?,?,?,?) ON CONFLICT(kind,title)
        DO UPDATE SET data=excluded.data,sha256=excluded.sha256,updated_at=excluded.updated_at`,
        body.kind, body.title, data, sha256, Date.now());
      return json(res, 200, { ok:true, sha256 }), true;
    }
    return false;
  };
}
