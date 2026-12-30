import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { migrateMail, createMailWorker } from '../src/mail.js';

test('mail queue delivers valid links and retries failures', async () => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE action_tokens(hash TEXT, expires INTEGER)');
  migrateMail(db);
  const hash = createHash('sha256').update('test-token').digest('hex');
  db.prepare('INSERT INTO action_tokens VALUES(?,?)').run(hash,Date.now()+60000);
  db.prepare('INSERT INTO email_outbox(id,recipient,purpose,link,token_hash,expires,next_attempt) VALUES(?,?,?,?,?,?,?)')
    .run('id','player@example.com','verify','https://example.com/action',hash,Date.now()+60000,0);
  let fail = true;
  const worker = createMailWorker(db,{ sendMail:async () => { if (fail) throw new Error('offline'); } });
  await worker();
  assert.equal(db.prepare('SELECT attempts FROM email_outbox').get().attempts,1);
  db.exec('UPDATE email_outbox SET next_attempt=0');
  fail = false;
  await worker();
  assert.equal(db.prepare('SELECT count(*) n FROM email_outbox').get().n,0);
  db.close();
});
