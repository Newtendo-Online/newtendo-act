import { migrateFeatures, createFeatures } from './features.js';
import { createOAuth } from './oauth.js';
import { serveStatic } from './static.js';
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { openDatabase, publicAccount } from './database.js';
import { hashPassword, verifyPassword, newToken, tokenHash, validateRegistration } from './security.js';

const SESSION_MS = 7 * 24 * 60 * 60 * 1000;

function json(res, status, value) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(JSON.stringify(value));
}

async function readJson(req, limit = 8192) {
  if (!req.headers['content-type']?.toLowerCase().startsWith('application/json'))
    throw Object.assign(new Error('JSON content type required.'), { status: 415 });
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw Object.assign(new Error('Request too large.'), { status: 413 });
    chunks.push(chunk);
  }
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error();
    return body;
  } catch {
    throw Object.assign(new Error('Invalid JSON.'), { status: 400 });
  }
}

export function createAccountServer({ databasePath = 'data/accounts.sqlite' } = {}) {
  const db = openDatabase(databasePath);
  migrateFeatures(db);
  const attempts = new Map();
  function allowed(ip) {
    const now = Date.now();
    for (const [key, entry] of attempts) if (entry.until <= now) attempts.delete(key);
    let entry = attempts.get(ip);
    if (!entry) {
      if (attempts.size >= 10000) return false;
      entry = { count: 0, until: now + 60000 };
      attempts.set(ip, entry);
    }
    return ++entry.count <= 20;
  }
  function issueSession(id) {
    if (!db.prepare('SELECT 1 FROM accounts WHERE id=? AND disabled=0').get(id))
      throw Object.assign(new Error('Account disabled.'), { status: 403 });
    const token = newToken();
    const expiresAt = Date.now() + SESSION_MS;
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
    db.prepare('INSERT INTO sessions(token_hash,account_id,expires_at,id,created_at) VALUES (?,?,?,?,?)').run(tokenHash(token), id, expiresAt, randomUUID(), Date.now());
    return { token, expiresAt: new Date(expiresAt).toISOString() };
  }
  function authenticated(req) {
    const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(req.headers.authorization || '');
    if (!match) return null;
    return db.prepare(`SELECT a.*, s.token_hash FROM sessions s JOIN accounts a
      ON a.id = s.account_id WHERE s.token_hash = ? AND s.expires_at > ? AND a.disabled=0`)
      .get(tokenHash(match[1]), Date.now());
  }

  const handleFeatures = createFeatures({ db, json, readJson, authenticated, allowed });
  function issueAccess(id) {
    if (!db.prepare('SELECT 1 FROM accounts WHERE id=? AND disabled=0').get(id))
      throw Object.assign(new Error('Account disabled.'), { status: 403 });
    const token = newToken();
    db.prepare('DELETE FROM oauth_access WHERE expires<=?').run(Date.now());
    db.prepare('INSERT INTO oauth_access VALUES(?,?,?)').run(tokenHash(token),id,Date.now()+3600000);
    return token;
  }
  function accessIdentity(req) {
    const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(req.headers.authorization || '');
    if (!match) return null;
    return db.prepare(`SELECT a.id,a.username FROM oauth_access t JOIN accounts a ON a.id=t.account_id
      WHERE t.hash=? AND t.expires>? AND a.disabled=0`).get(tokenHash(match[1]),Date.now()) || null;
  }
  const handleOAuth = createOAuth({ readJson, json, authenticated, issueAccess, accessIdentity, serveStatic });

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      const path = url.pathname;
      if (await handleOAuth(req, res, url)) return;
      if (await handleFeatures(req, res, url)) return;
      if (req.method === 'GET' && serveStatic(path, res)) return;
      if (req.method === 'GET' && path === '/api/health') return json(res, 200, { ok: true });
      if (req.method === 'POST' && (path === '/api/register' || path === '/api/login')) {
        if (!allowed(req.socket.remoteAddress || 'unknown'))
          return json(res, 429, { error: 'Too many attempts. Try again in a minute.' });
        const body = await readJson(req);
        if (path === '/api/register') {
          const error = validateRegistration(body);
          if (error) return json(res, 400, { error });
          const username = body.username.trim();
          const email = body.email.trim().toLowerCase();
          const hash = await hashPassword(body.password);
          const id = randomUUID();
          try {
            db.prepare('INSERT INTO accounts(id,username,email,password_hash,created_at) VALUES (?, ?, ?, ?, ?)')
              .run(id, username, email, hash, Date.now());
          } catch (error) {
            if (String(error.message).includes('UNIQUE constraint'))
              return json(res, 409, { error: 'Username or email already in use.' });
            throw error;
          }
          const account = db.prepare('SELECT * FROM accounts WHERE id = ?').get(id);
          if (databasePath !== ':memory:') {
            try { handleFeatures.notifyRegistration(account); } catch (error) { console.error('Could not write to the local outbox.', error.message); }
          }
          return json(res, 201, { account: publicAccount(account), ...issueSession(id) });
        }
        const login = typeof body.login === 'string' ? body.login.trim() : '';
        const password = body.password;
        if (!login || typeof password !== 'string' || password.length > 128)
          return json(res, 401, { error: 'Invalid credentials.' });
        const account = db.prepare('SELECT * FROM accounts WHERE email = ? OR username = ?').get(login, login);
        // Perform a derivation even for unknown accounts.
        const stored = account?.password_hash || '00000000000000000000000000000000:' + '0'.repeat(128);
        const valid = await verifyPassword(password, stored);
        if (!account || !valid || account.disabled) return json(res, 401, { error: 'Invalid credentials.' });
        return json(res, 200, { account: publicAccount(account), ...issueSession(account.id) });
      }
      if ((req.method === 'GET' && path === '/api/me') ||
          (req.method === 'POST' && path === '/api/logout')) {
        const account = authenticated(req);
        if (!account) return json(res, 401, { error: 'Invalid or expired session.' });
        if (path === '/api/logout') {
          db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(account.token_hash);
          return json(res, 200, { ok: true });
        }
        return json(res, 200, { account: publicAccount(account) });
      }
      return json(res, 404, { error: 'Route not found.' });
    } catch (error) {
      if (!error.status) console.error(error);
      if (!res.headersSent && !res.destroyed)
        json(res, error.status || 500, { error: error.status ? error.message : 'Internal error.' });
    }
  });
  server.requestTimeout = 15000;
  return { server, closeDatabase: () => db.close() };
}
