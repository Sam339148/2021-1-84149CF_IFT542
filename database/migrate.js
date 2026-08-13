/**
 * Creates the database (if absent) and applies database/schema.sql.
 *   node database/migrate.js            apply schema to the app database
 *   node database/migrate.js --fresh    drop existing tables first
 *   node database/migrate.js --test     target the test database
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import pg from 'pg';

const args = new Set(process.argv.slice(2));
if (args.has('--test')) process.env.NODE_ENV = 'test';

const { config, ROOT } = await import('../src/config.js');
const { Client } = pg;

// PostgreSQL has no CREATE DATABASE IF NOT EXISTS, and CREATE DATABASE cannot
// run inside a transaction, so connect to the maintenance database first.
const maintenance = new Client({
  host: config.db.host, port: config.db.port,
  user: config.db.user, password: config.db.password,
  database: 'postgres',
});
await maintenance.connect();

const exists = await maintenance.query('SELECT 1 FROM pg_database WHERE datname = $1', [config.db.database]);
if (exists.rowCount === 0) {
  // The name comes from configuration, not from a request, and is additionally
  // quoted as an identifier - values are never interpolated into SQL text.
  const safeName = config.db.database.replace(/"/g, '""');
  await maintenance.query(`CREATE DATABASE "${safeName}" ENCODING 'UTF8'`);
  console.log(`Created database "${config.db.database}".`);
}
await maintenance.end();

const client = new Client({
  host: config.db.host, port: config.db.port,
  user: config.db.user, password: config.db.password,
  database: config.db.database,
});
await client.connect();

if (args.has('--fresh')) {
  await client.query(`DROP TABLE IF EXISTS
      login_attempts, documents, enrolments, courses, users CASCADE`);
  console.log('Dropped existing tables.');
}

const sql = await fs.readFile(path.join(ROOT, 'database/schema.sql'), 'utf8');
await client.query(sql);
await client.end();

console.log(`Schema applied to "${config.db.database}".`);
