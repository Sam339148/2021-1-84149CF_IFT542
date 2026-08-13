/**
 * Unit tests for the security primitives. No database required:
 *   node --test tests/unit.security.test.js
 */
import './setup.js';
import test from 'node:test';
import assert from 'node:assert/strict';

import { hashPassword, verifyPassword, looksLikeInsecureHash } from '../src/security/password.js';
import { validateEmail, validatePassword, validateCourseCode, validateId } from '../src/security/validator.js';
import { encodeHtml, encodeJs, safeHref } from '../src/security/encode.js';
import { tokensMatch } from '../src/security/csrf.js';
import { generateTotp, verifyTotp } from '../src/security/totp.js';
import { isBlockedAddress, assertSafeUrl, UrlRejected } from '../src/security/urlGuard.js';
import { maskIp, pseudonymise } from '../src/security/logger.js';

/* ------------------------------------------------- password storage ------ */

test('password hash is salted, algorithm-tagged and never plaintext', async () => {
  const plain = 'Lab-Student-Pass1!';
  const hash = await hashPassword(plain);

  assert.notEqual(hash, plain, 'hash must not equal the plaintext');
  assert.ok(!hash.includes(plain), 'hash must not contain the plaintext');
  assert.match(hash, /^\$(argon2id|scrypt)\$/, 'hash must be algorithm-tagged');
  assert.equal(looksLikeInsecureHash(hash), false);

  const second = await hashPassword(plain);
  assert.notEqual(hash, second, 'same password must produce different hashes (unique salt)');
});

test('verifyPassword accepts the correct password and rejects everything else', async () => {
  const hash = await hashPassword('Lab-Student-Pass1!');
  assert.equal(await verifyPassword(hash, 'Lab-Student-Pass1!'), true);
  assert.equal(await verifyPassword(hash, 'Lab-Student-Pass1'), false);
  assert.equal(await verifyPassword(hash, ''), false);
  assert.equal(await verifyPassword('plaintextpassword', 'plaintextpassword'), false,
    'a legacy plaintext column must never authenticate');
});

/* ------------------------------------------------------- validation ------ */

test('email validation enforces type, length and format', () => {
  assert.equal(validateEmail('Student@Lab.Local').value, 'student@lab.local');
  assert.equal(validateEmail('not-an-email').ok, false);
  assert.equal(validateEmail('a@b').ok, false);
  assert.equal(validateEmail('x'.repeat(250) + '@lab.local').ok, false);
  assert.equal(validateEmail(12345).ok, false);
  assert.equal(validateEmail({ toString: () => 'a@b.com' }).ok, false, 'objects must be rejected, not coerced');
});

test('password policy enforces length and character classes', () => {
  assert.equal(validatePassword('short1!A').ok, false);
  assert.equal(validatePassword('alllowercaseletters').ok, false);
  assert.equal(validatePassword('Lab-Student-Pass1!').ok, true);
});

test('identifier and course-code validation reject non-conforming input', () => {
  assert.equal(validateId('3').value, 3);
  assert.equal(validateId('3; DROP').ok, false);
  assert.equal(validateId(-1).ok, false);
  assert.equal(validateCourseCode('ift 542').value, 'IFT 542');
  assert.equal(validateCourseCode('IFT542X').ok, false);
});

/* ------------------------------------------------------------- XSS ------- */

test('HTML encoder neutralises every markup-significant character', () => {
  const out = encodeHtml('<img src=x onerror="alert(1)">');
  assert.ok(!out.includes('<'), 'angle brackets must be encoded');
  assert.ok(!out.includes('"'), 'quotes must be encoded');
  assert.equal(encodeHtml("O'Brien & Co"), 'O&#39;Brien &amp; Co');
});

test('JS-context encoder escapes the tag-closing sequence', () => {
  assert.ok(!encodeJs('</script>').includes('<'));
});

test('safeHref downgrades non-http schemes to an inert link', () => {
  assert.equal(safeHref('https://example.com/a'), 'https://example.com/a');
  assert.equal(safeHref('javascript:alert(1)'), '#');
  assert.equal(safeHref('data:text/html;base64,AAAA'), '#');
});

/* ------------------------------------------------------------ CSRF ------- */

test('CSRF token comparison is exact and type-safe', () => {
  assert.equal(tokensMatch('abc123', 'abc123'), true);
  assert.equal(tokensMatch('abc123', 'abc124'), false);
  assert.equal(tokensMatch('abc123', 'abc123 '), false);
  assert.equal(tokensMatch('abc123', undefined), false);
  assert.equal(tokensMatch(undefined, undefined), false);
});

/* ------------------------------------------------------------- MFA ------- */

test('TOTP verification accepts the current code and rejects stale ones', () => {
  const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
  const now = Date.now();
  assert.equal(verifyTotp(secret, generateTotp(secret, now), now), true);
  assert.equal(verifyTotp(secret, '000000', now), generateTotp(secret, now) === '000000');
  assert.equal(verifyTotp(secret, generateTotp(secret, now - 10 * 60_000), now), false);
  assert.equal(verifyTotp(secret, 'abcdef', now), false);
});

/* ------------------------------------------------------------ SSRF ------- */

test('address classifier blocks loopback, private, link-local and metadata ranges', () => {
  for (const ip of ['127.0.0.1', '0.0.0.0', '10.1.2.3', '172.16.5.4', '192.168.1.10',
                    '169.254.169.254', '100.64.0.1', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1']) {
    assert.equal(isBlockedAddress(ip), true, `${ip} must be blocked`);
  }
  for (const ip of ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946']) {
    assert.equal(isBlockedAddress(ip), false, `${ip} must be allowed`);
  }
});

test('URL guard rejects unsafe schemes, hosts and resolved ranges', async () => {
  // A stub resolver keeps the test offline - nothing outside localhost is contacted.
  const stub = { lookup: async () => [{ address: '127.0.0.1', family: 4 }] };
  const reasons = [];
  for (const url of [
    'file:///etc/passwd',
    'http://127.0.0.1:3000/admin',
    'http://169.254.169.254/latest/meta-data/',
    'http://user:pass@example.com/',
    'http://example.com:8080/',
    'http://not-on-the-allowlist.test/',
    'notaurl',
  ]) {
    await assert.rejects(() => assertSafeUrl(url, { resolver: stub }), UrlRejected, `expected rejection: ${url}`);
    reasons.push(url);
  }
  assert.equal(reasons.length, 7);

  // Allowlisted host that resolves into a private range is still refused
  // (this is the DNS-rebinding case).
  await assert.rejects(
    () => assertSafeUrl('https://example.com/notes', { resolver: stub }),
    (e) => e.reason === 'resolves_to_blocked_range',
  );

  // Allowlisted host resolving to a public address passes validation.
  const ok = await assertSafeUrl('https://example.com/notes', {
    resolver: { lookup: async () => [{ address: '93.184.216.34', family: 4 }] },
  });
  assert.equal(ok.pinnedIp, '93.184.216.34');
});

/* ---------------------------------------------------------- logging ------ */

test('log helpers minimise personal data', () => {
  assert.equal(maskIp('192.168.10.44'), '192.168.10.0');
  assert.equal(maskIp('::ffff:127.0.0.1'), '127.0.0.0');
  const ref = pseudonymise('student@lab.local');
  assert.match(ref, /^u_[0-9a-f]{12}$/);
  assert.ok(!ref.includes('student'), 'the address must not survive in the log reference');
  assert.equal(ref, pseudonymise('Student@Lab.Local'), 'pseudonym must be stable');
});
