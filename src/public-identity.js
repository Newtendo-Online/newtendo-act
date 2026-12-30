import { randomInt } from 'node:crypto';

export function migratePublicIdentities(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS public_identities (
    pid INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE CASCADE,
    friend_code TEXT NOT NULL UNIQUE
  );
  INSERT INTO sqlite_sequence(name,seq) SELECT 'public_identities',1800000000
    WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name='public_identities');`);
  const missing = db.prepare(`SELECT a.id FROM accounts a LEFT JOIN public_identities p
    ON p.account_id=a.id WHERE p.account_id IS NULL`).all();
  for (const account of missing) ensurePublicIdentity(db, account.id);
}

export function ensurePublicIdentity(db, id) {
  const lookup = db.prepare('SELECT pid,friend_code FROM public_identities WHERE account_id=?');
  let identity = lookup.get(id);
  if (identity) return identity;
  for (let i=0; i<10; i++) {
    const digits = randomInt(1000000000000).toString().padStart(12,'0');
    const code = 'SW-' + digits.slice(0,4) + '-' + digits.slice(4,8) + '-' + digits.slice(8);
    db.prepare('INSERT OR IGNORE INTO public_identities(account_id,friend_code) VALUES(?,?)').run(id,code);
    identity = lookup.get(id);
    if (identity) return identity;
  }
  throw new Error('Could not allocate public identity.');
}

export function emulatorAccount(db, id) {
  const account = db.prepare(`SELECT a.id,a.username,a.email,a.created_at,COALESCE(p.verified,0) verified,
    COALESCE(p.country,'') country FROM accounts a LEFT JOIN profiles p ON p.account_id=a.id
    WHERE a.id=? AND a.disabled=0`).get(id);
  if (!account) return null;
  const identity = ensurePublicIdentity(db,id);
  return { id:identity.pid, username:account.username, email:account.email, pid:identity.pid,
    friend_code:identity.friend_code, created_at:new Date(account.created_at).toISOString(),
    email_verified:!!account.verified, country:account.country };
}
