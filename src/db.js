import pg from 'pg';
import { config } from './config.js';

const { Pool, types } = pg;

// COUNT() and other 64-bit integers arrive as strings by default so that large
// values are not silently truncated. The counts in this application are small,
// so parse them to Number for straightforward comparisons.
types.setTypeParser(20, (v) => (v === null ? null : Number(v)));

let pool;

export function getPool() {
  if (!pool) {
    pool = new Pool({
      host: config.db.host,
      port: config.db.port,
      user: config.db.user,
      password: config.db.password,
      database: config.db.database,
      max: config.db.connectionLimit,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
      // Applications never talk to the database as a superuser; see README §4.
      application_name: 'ift542_registration',
    });
    pool.on('error', () => { /* a broken idle client must not crash the process */ });
  }
  return pool;
}

/**
 * Run a parameterised query. Values are passed separately from the SQL text,
 * so PostgreSQL uses the extended query protocol: the statement is parsed and
 * planned before any user value is bound, and a bound value can therefore
 * never become syntax.
 *
 * A useful consequence for Task 2: the extended protocol accepts exactly ONE
 * statement per call, so a parameterised query cannot be extended into a
 * stacked query. (Note the precise scope of that guarantee - it applies to
 * calls that carry parameters. A call with no parameters at all uses the
 * simple protocol, which does permit multiple statements; that is why every
 * statement built from request data in this project is parameterised, and why
 * no SQL text anywhere in src/ is assembled by string concatenation.)
 */
export async function query(sql, params = []) {
  const result = await getPool().query(sql, params);
  return result.rows;
}

export async function queryOne(sql, params = []) {
  const rows = await query(sql, params);
  return rows[0] ?? null;
}

export async function closePool() {
  if (pool) {
    await pool.end();
    pool = undefined;
  }
}
