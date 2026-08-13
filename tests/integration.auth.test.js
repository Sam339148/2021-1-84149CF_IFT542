/**
 * End-to-end authentication tests (Task 2, activity 15).
 * Requires the seeded TEST database:  npm test
 */
import './setup.js';
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, createClient, loginAs } from './helpers.js';
import { config } from '../src/config.js';
import { query, closePool } from '../src/db.js';
import { listPasswordHashes } from '../src/repositories/userRepository.js';
import { looksLikeInsecureHash } from '../src/security/password.js';

let server;
before(async () => { server = await startServer(); });
after(async () => { await server.close(); await closePool(); });

const freshClient = () => createClient(server.base);

test('valid credentials authenticate and start a session', async () => {
  const c = freshClient();
  const before = c.jar.get('ift542.sid');
  const res = await loginAs(c, config.seed.studentEmail, config.seed.studentPassword);

  assert.equal(res.status, 302);
  assert.equal(res.location, '/dashboard');
  assert.notEqual(c.jar.get('ift542.sid'), before, 'session ID must be regenerated on login');

  const dash = await c.get('/dashboard');
  assert.equal(dash.status, 200);
  assert.ok(dash.body.includes('Amina Test Student'));
});

test('invalid password is rejected with a generic message', async () => {
  const c = freshClient();
  const res = await loginAs(c, config.seed.studentEmail, 'Wrong-Password-9!');
  assert.equal(res.status, 401);
  assert.ok(res.body.includes('Invalid email or password.'));
  assert.ok(!/no such user|unknown account|column|SQL|syntax/i.test(res.body),
    'the response must not disclose which factor failed or any driver detail');
});

test('unknown account produces the identical response (no user enumeration)', async () => {
  const c = freshClient();
  const res = await loginAs(c, 'does.not.exist@lab.local', 'Wrong-Password-9!');
  assert.equal(res.status, 401);
  assert.ok(res.body.includes('Invalid email or password.'));
});

test('protected pages are unreachable without a session', async () => {
  const c = freshClient();
  const res = await c.get('/dashboard');
  assert.equal(res.status, 302);
  assert.ok(res.location.startsWith('/login'));
});

test('a student cannot reach the admin area (authorisation is server-side)', async () => {
  const c = freshClient();
  await loginAs(c, config.seed.studentEmail, config.seed.studentPassword);
  const res = await c.get('/admin/courses');
  assert.equal(res.status, 403);
});

test('a privileged account is held at the second factor before it is authenticated', async () => {
  const c = freshClient();
  const res = await loginAs(c, config.seed.adminEmail, config.seed.adminPassword);
  assert.equal(res.location, '/login/mfa', 'password alone must not complete admin login');

  const stillDenied = await c.get('/admin/courses');
  assert.ok([302, 403].includes(stillDenied.status), 'admin pages stay closed until TOTP succeeds');
});

test('repeated failures trigger a temporary lockout', async () => {
  const email = 'lockout.target@lab.local';
  await query('DELETE FROM login_attempts WHERE email = $1', [email]);

  let last;
  for (let i = 0; i < config.login.maxAttempts + 1; i += 1) {
    last = await loginAs(freshClient(), email, 'Wrong-Password-9!');
  }
  assert.equal(last.status, 429, 'the account must be locked after the configured threshold');
  assert.ok(last.headers.get('retry-after'), 'a Retry-After header must be returned');

  await query('DELETE FROM login_attempts WHERE email = $1', [email]);
});

test('sign-out destroys the session', async () => {
  const c = freshClient();
  await loginAs(c, config.seed.studentEmail, config.seed.studentPassword);
  const token = await c.csrf('/profile');
  const out = await c.post('/logout', { form: { _csrf: token } });
  assert.equal(out.status, 302);
  const after = await c.get('/dashboard');
  assert.equal(after.status, 302, 'the destroyed session must no longer authenticate');
});

test('stored credentials are hashes, not plaintext', async () => {
  const rows = await listPasswordHashes();
  assert.ok(rows.length > 0);
  for (const row of rows) {
    assert.equal(looksLikeInsecureHash(row.password_hash), false,
      `user ${row.id} has a non-conforming password column`);
    assert.ok(row.password_hash.length >= 40);
    assert.ok(!row.password_hash.includes(config.seed.studentPassword));
    assert.ok(!row.password_hash.includes(config.seed.adminPassword));
  }
});
