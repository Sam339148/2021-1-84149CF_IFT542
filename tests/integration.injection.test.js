/**
 * SQL-injection resistance (Task 2, activities 10-11 and 15).
 *
 * These cases are defensive assertions, not exploitation tooling: each one
 * submits ordinary text that *contains SQL metacharacters* and asserts the
 * application treats it as a literal value. Because every statement binds its
 * parameters, the metacharacters can never change the meaning of the query.
 * Nothing here targets any system other than the local test database.
 */
import './setup.js';
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, createClient, loginAs } from './helpers.js';
import { config } from '../src/config.js';
import { query, queryOne, closePool } from '../src/db.js';
import { findByEmail } from '../src/repositories/userRepository.js';
import { searchCourses } from '../src/repositories/courseRepository.js';

let server;
before(async () => { server = await startServer(); });
after(async () => { await server.close(); await closePool(); });

// Ordinary strings that happen to contain SQL syntax characters.
const METACHARACTER_INPUTS = [
  "' OR '1'='1",
  'admin@lab.local\' --',
  '"; SELECT 1; --',
  "\\' OR 1=1 #",
  '%',
  '_',
];

test('metacharacter input in the login form never authenticates', async () => {
  for (const value of METACHARACTER_INPUTS) {
    const c = createClient(server.base);
    const res = await loginAs(c, value, value);
    assert.ok([400, 401].includes(res.status), `input ${JSON.stringify(value)} must not be accepted`);
    assert.ok(!res.location || !res.location.startsWith('/dashboard'),
      'no session may be issued for a value that is not a real credential');
  }
});

test('metacharacter input is bound as data, so the lookup simply finds nothing', async () => {
  for (const value of METACHARACTER_INPUTS) {
    const row = await findByEmail(value);
    assert.equal(row, null, `${JSON.stringify(value)} must be compared as a literal email string`);
  }
  // Sanity check: the same code path still finds a genuine account.
  const real = await findByEmail(config.seed.studentEmail);
  assert.ok(real, 'the parameterised lookup still works for legitimate input');
});

test('LIKE wildcards supplied by the user stay inside the bound value', async () => {
  const all = await searchCourses('');
  const wildcardOnly = await searchCourses('%');
  assert.equal(all.length, wildcardOnly.length,
    'a wildcard is matched as text within the parameter, not injected into the SQL');
  const none = await searchCourses("' UNION SELECT 1,2,3,4,5,6 --");
  assert.equal(none.length, 0, 'the statement shape is fixed and cannot be extended');
});

test('the schema is intact after every case above (no statement was executed as code)', async () => {
  const users = await queryOne('SELECT COUNT(*) AS total FROM users');
  const courses = await queryOne('SELECT COUNT(*) AS total FROM courses');
  assert.ok(Number(users.total) >= 3, 'user rows are untouched');
  assert.ok(Number(courses.total) >= 5, 'course rows are untouched');

  const tables = await query(
    `SELECT table_name AS t FROM information_schema.tables WHERE table_schema = $1`,
    ['public'],
  );
  const names = tables.map((r) => String(r.t).toLowerCase());
  for (const expected of ['users', 'courses', 'enrolments', 'documents', 'login_attempts']) {
    assert.ok(names.includes(expected), `table ${expected} still exists`);
  }
});

test('a parameterised call cannot be extended into a stacked query', async () => {
  // Any statement carrying a bound value travels over PostgreSQL's extended
  // query protocol, which accepts exactly one command per call. This is the
  // case that matters: every statement built from request data is
  // parameterised, so none of them can be stacked.
  await assert.rejects(
    () => query('SELECT $1::int AS a; SELECT 2 AS b', [1]),
    (err) => /cannot insert multiple commands/i.test(err.message),
    'a second command alongside a bound parameter is refused before execution',
  );
});

test('numeric route parameters are validated before they reach the database', async () => {
  const c = createClient(server.base);
  await loginAs(c, config.seed.studentEmail, config.seed.studentPassword);
  const res = await c.get('/documents/9%20OR%201=1/download');
  assert.equal(res.status, 400, 'a non-integer identifier is rejected by the validator');
});
