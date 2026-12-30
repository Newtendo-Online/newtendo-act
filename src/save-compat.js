const limit = 5 * 1024 * 1024;
const failure = (status, error) => { throw Object.assign(new Error(error), { status }); };

export function migrateSaveCompatibility(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS save_backups (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    title TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY(account_id,title)
  );`);
}

export function createSaveCompatibility({ db, authenticated, json }) {
  const get = (sql, ...args) => db.prepare(sql).get(...args);
  const run = (sql, ...args) => db.prepare(sql).run(...args);
  return async (req, res, url) => {
    const match = /^\/api\/save\/([^/]+)(?:\/(info))?$/.exec(url.pathname);
    if (!match) return false;
    const account = authenticated(req);
    if (!account) failure(401, 'Invalid or expired session.');
    const title = match[1].toLowerCase();
    if (!/^[0-9a-f]{16}$/.test(title)) failure(400, 'Invalid title ID.');
    const existing = () => get('SELECT data,updated_at FROM saves WHERE account_id=? AND title=?',account.id,title);
    if (match[2] === 'info' && req.method === 'GET') {
      const row = existing();
      const name = get('SELECT title FROM games WHERE id=?',title)?.title || '';
      json(res,200,row ? { titleId:title, exists:true, size:row.data.length, name,
        updatedAt:new Date(row.updated_at).toISOString() } : { titleId:title, exists:false, size:0 });
      return true;
    }
    if (match[2]) failure(405, 'Method not allowed.');
    if (req.method === 'GET' || req.method === 'HEAD') {
      const row = existing();
      if (!row) { res.writeHead(204); res.end(); return true; }
      res.writeHead(200, { 'Content-Type':'application/octet-stream', 'Content-Length':row.data.length,
        'Cache-Control':'no-store' });
      res.end(req.method === 'HEAD' ? undefined : Buffer.from(row.data));
      return true;
    }
    if (req.method === 'DELETE') {
      run('DELETE FROM saves WHERE account_id=? AND title=?',account.id,title);
      run('DELETE FROM save_backups WHERE account_id=? AND title=?',account.id,title);
      json(res,200,{ ok:true }); return true;
    }
    if (req.method !== 'PUT' && req.method !== 'POST') failure(405, 'Method not allowed.');
    if (Number(req.headers['content-length'] || 0) > limit) failure(413, 'Save too large.');
    let size = 0;
    const chunks = [];
    for await (const chunk of req) {
      size += chunk.length;
      if (size > limit) failure(413, 'Save too large.');
      chunks.push(chunk);
    }
    const data = Buffer.concat(chunks);
    db.exec('BEGIN IMMEDIATE');
    let result;
    try {
      const old = existing();
      const usage = get('SELECT COALESCE(sum(length(data)),0) n FROM saves WHERE account_id=? AND title<>?',account.id,title).n;
      if (usage + size > limit) failure(413, 'Cloud storage limit reached.');
      if (old && old.data.length >= 4096 && size < old.data.length / 2) {
        result = { ok:true, kept:true, size:old.data.length };
      } else {
        if (old && old.data.length) run(`INSERT INTO save_backups VALUES(?,?,?)
          ON CONFLICT(account_id,title) DO UPDATE SET data=excluded.data`,account.id,title,old.data);
        run(`INSERT INTO saves VALUES(?,?,?,?) ON CONFLICT(account_id,title)
          DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at`,account.id,title,data,Date.now());
        result = { ok:true, size };
      }
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    json(res,200,result);
    return true;
  };
}
