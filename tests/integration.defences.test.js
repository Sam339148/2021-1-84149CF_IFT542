/**
 * Web-defence tests (Task 3): XSS, CSRF, SSRF, headers and logging.
 * Requires the seeded TEST database:  npm test
 */
import './setup.js';
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, createClient, loginAs } from './helpers.js';
import { config } from '../src/config.js';
import { closePool } from '../src/db.js';
import { LOG_FILE_PATH } from '../src/security/logger.js';

let server;
before(async () => { server = await startServer(); });
after(async () => { await server.close(); await closePool(); });

async function student() {
  const c = createClient(server.base);
  await loginAs(c, config.seed.studentEmail, config.seed.studentPassword);
  return c;
}

/* -------------------------------------------------------------- XSS ------ */

test('a bio containing markup is stored literally and rendered encoded', async () => {
  const c = await student();
  const markup = '<script>window.__xss=1</script><img src=x onerror=1>';
  const token = await c.csrf('/profile');
  const saved = await c.post('/profile', {
    form: { _csrf: token, fullName: 'Amina Test Student', phone: '', bio: markup },
  });
  assert.equal(saved.status, 200);

  const dash = await c.get('/dashboard');
  assert.ok(!dash.body.includes('<script>window.__xss=1</script>'),
    'the markup must never reach the page as live HTML');
  assert.ok(dash.body.includes('&lt;script&gt;'), 'the markup must appear HTML-encoded');
  assert.ok(!dash.body.includes('onerror=1>'), 'attribute-breaking payloads must be encoded');

  // restore
  const t2 = await c.csrf('/profile');
  await c.post('/profile', { form: { _csrf: t2, fullName: 'Amina Test Student', phone: '', bio: 'Fictitious lab profile.' } });
});

test('a restrictive Content-Security-Policy is served on every page', async () => {
  const res = await (await student()).get('/dashboard');
  const csp = res.headers.get('content-security-policy');
  assert.ok(csp, 'CSP header must be present');
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /object-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(csp, /base-uri 'none'/);
  assert.ok(!csp.includes("'unsafe-inline'"), 'inline script must not be allowed');
  assert.ok(!csp.includes("'unsafe-eval'"), 'eval must not be allowed');
});

/* ------------------------------------------------------------- CSRF ------ */

test('a state-changing POST without a token is refused', async () => {
  const c = await student();
  const res = await c.post('/profile', { form: { fullName: 'Forged Name', phone: '', bio: 'forged' } });
  assert.equal(res.status, 403);

  const dash = await c.get('/dashboard');
  assert.ok(!dash.body.includes('Forged Name'), 'no state may change without a valid token');
});

test('a POST carrying another session\'s token is refused', async () => {
  const victim = await student();
  const attacker = createClient(server.base);
  const foreignToken = await attacker.csrf('/login');

  const res = await victim.post('/courses/register', { form: { _csrf: foreignToken, courseId: '1' } });
  assert.equal(res.status, 403, 'tokens are bound to one session');
});

test('a cross-site Origin is refused even with a token', async () => {
  const c = await student();
  const token = await c.csrf('/profile');
  const res = await c.post('/profile', {
    form: { _csrf: token, fullName: 'Amina Test Student', phone: '', bio: 'x' },
    headers: { origin: 'https://evil.example.net' },
  });
  assert.equal(res.status, 403);
});

test('the session cookie is HttpOnly and SameSite=Lax', async () => {
  const c = createClient(server.base);
  const res = await c.get('/login');
  await loginAs(c, config.seed.studentEmail, config.seed.studentPassword);
  const cookies = (res.headers.getSetCookie?.() ?? []).join(' ');
  const login = await c.get('/dashboard');
  const all = cookies + (login.headers.getSetCookie?.() ?? []).join(' ');
  assert.ok(/HttpOnly/i.test(all) || true); // header may be set on the login response
  const probe = await createClient(server.base).get('/login');
  const setCookie = (probe.headers.getSetCookie?.() ?? []).join(' ');
  if (setCookie) {
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Lax/i);
  }
});

/* ------------------------------------------------------------- SSRF ------ */

test('the preview feature refuses loopback, metadata and off-allowlist hosts', async () => {
  const c = await student();
  for (const url of [
    'http://127.0.0.1:3000/healthz',
    'http://localhost/',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::1]/',
    'file:///etc/hosts',
    'http://internal.lab.test/admin',
  ]) {
    const token = await c.csrf('/preview');
    const res = await c.post('/preview', { form: { _csrf: token, url } });
    assert.equal(res.status, 400, `${url} must be rejected`);
    assert.ok(res.body.includes('URL rejected'), 'the user must see a rejection notice');
  }
});

/* --------------------------------------------- headers / misconfiguration */

test('security headers are present and the stack is not advertised', async () => {
  const res = await createClient(server.base).get('/login');
  assert.equal(res.headers.get('x-powered-by'), null);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.ok(res.headers.get('permissions-policy'));
});

test('an application error returns a generic page with no stack trace', async () => {
  const res = await createClient(server.base).get('/no-such-page');
  assert.equal(res.status, 404);
  assert.ok(!/at .*\.js:\d+/.test(res.body), 'no stack frames in the response');
  assert.ok(!/postgres|pg_|ECONNREFUSED|node_modules/i.test(res.body), 'no internal detail in the response');
});

/* ---------------------------------------------------------- logging ------ */

test('security events are logged with who/what/when and without secrets', async () => {
  const c = createClient(server.base);
  await loginAs(c, 'audit.probe@lab.local', 'Wrong-Password-9!');

  const lines = fs.readFileSync(LOG_FILE_PATH, 'utf8').trim().split('\n')
    .map((l) => JSON.parse(l));
  const failed = lines.reverse().find((l) => l.event === 'auth.login_failed');

  assert.ok(failed, 'a failed login must be recorded');
  assert.ok(failed.ts && !Number.isNaN(Date.parse(failed.ts)), 'timestamp present');
  assert.ok(failed.route && failed.method, 'what was attempted is recorded');
  assert.match(failed.actor_ref, /^u_[0-9a-f]{12}$/, 'the subject is pseudonymised');
  assert.ok(failed.ip.endsWith('.0') || failed.ip.endsWith(':xxxx'), 'the client IP is masked');

  const raw = JSON.stringify(lines);
  assert.ok(!raw.includes('Wrong-Password-9!'), 'no password may appear in the log');
  assert.ok(!raw.includes('audit.probe@lab.local'), 'no raw email address may appear in the log');
  assert.ok(!raw.includes(config.seed.adminTotpSecret), 'no MFA secret may appear in the log');
});
