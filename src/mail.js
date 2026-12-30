import { createHash, randomUUID } from 'node:crypto';
import nodemailer from 'nodemailer';

const digest = value => createHash('sha256').update(value).digest('hex');
export function smtpConfigured() {
  return !!(process.env.NEWTENDO_SMTP_HOST && process.env.NEWTENDO_SMTP_FROM);
}
export function migrateMail(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS email_outbox (
    id TEXT PRIMARY KEY, recipient TEXT NOT NULL, purpose TEXT NOT NULL,
    link TEXT NOT NULL, token_hash TEXT NOT NULL, expires INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL
  );`);
}
export function queueEmail(db, recipient, purpose, link, token, expires) {
  if (!smtpConfigured()) return false;
  db.prepare('DELETE FROM email_outbox WHERE recipient=? AND purpose=?').run(recipient,purpose);
  db.prepare('INSERT INTO email_outbox(id,recipient,purpose,link,token_hash,expires,next_attempt) VALUES(?,?,?,?,?,?,?)')
    .run(randomUUID(),recipient,purpose,link,digest(token),expires,Date.now());
  return true;
}
export function createMailWorker(db, transport = null) {
  let busy = false;
  const port = Number(process.env.NEWTENDO_SMTP_PORT || 587);
  const sender = process.env.NEWTENDO_SMTP_FROM;
  const mailer = transport || (smtpConfigured() ? nodemailer.createTransport({
    host:process.env.NEWTENDO_SMTP_HOST, port, secure:port === 465, requireTLS:port !== 465,
    auth:process.env.NEWTENDO_SMTP_USER ? { user:process.env.NEWTENDO_SMTP_USER, pass:process.env.NEWTENDO_SMTP_PASSWORD } : undefined,
    connectionTimeout:15000, socketTimeout:30000, disableFileAccess:true, disableUrlAccess:true, maxRecipients:1
  }) : null);
  return async function flushMail() {
    if (!mailer || busy) return;
    busy = true;
    try {
      const now = Date.now();
      db.prepare('DELETE FROM email_outbox WHERE expires<=? OR token_hash NOT IN (SELECT hash FROM action_tokens WHERE expires>?)').run(now,now);
      const rows = db.prepare('SELECT * FROM email_outbox WHERE next_attempt<=? ORDER BY next_attempt LIMIT 10').all(now);
      for (const row of rows) {
        try {
          await mailer.sendMail({ from:sender || 'Newtendo <noreply@example.com>', to:row.recipient,
            subject:row.purpose === 'verify' ? 'Verify your Newtendo email' : 'Reset your Newtendo password',
            text:(row.purpose === 'verify' ? 'Verify your email address' : 'Reset your password') + ':\n' + row.link });
          db.prepare('DELETE FROM email_outbox WHERE id=?').run(row.id);
        } catch {
          const delay = Math.min(3600000, 30000 * 2 ** Math.min(row.attempts, 7));
          db.prepare('UPDATE email_outbox SET attempts=attempts+1,next_attempt=? WHERE id=?').run(Date.now()+delay,row.id);
        }
      }
    } finally { busy = false; }
  };
}
