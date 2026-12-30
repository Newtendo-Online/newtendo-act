import { createAccountServer } from './app.js';

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '127.0.0.1';
const { server, flushMail } = createAccountServer({ databasePath: process.env.DATABASE_PATH || 'data/accounts.sqlite' });
server.listen(port, host, () => console.log('Newtendo Account : http://' + host + ':' + port));
const deliver = () => { void flushMail().catch(() => console.error('Email queue processing failed.')); };
deliver();
setInterval(deliver, 15000).unref();
