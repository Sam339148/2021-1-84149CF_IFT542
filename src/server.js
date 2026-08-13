import { createApp } from './app.js';
import { config } from './config.js';
import { getPool, closePool } from './db.js';

const app = createApp();

const server = app.listen(config.port, '127.0.0.1', async () => {
  try {
    await getPool().query('SELECT 1');
    console.log(`IFT542 lab app listening on http://localhost:${config.port} (${config.env})`);
    console.log('Bound to 127.0.0.1 only - localhost lab use, per the assignment restriction.');
  } catch (err) {
    console.error('Database connection failed. Check .env and run `npm run db:migrate`.');
    console.error(err.message);
    process.exit(1);
  }
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    server.close(async () => { await closePool(); process.exit(0); });
  });
}
