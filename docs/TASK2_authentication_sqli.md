# Task 2 — Secure Authentication and SQL Injection Remediation

---

## 2.1 Locating the unsafe pattern and the affected data flow

The unsafe pattern is the construction of an SQL statement by joining developer text to
request text. The full before/after excerpt is in
**`docs/before-after/legacy-login-REFERENCE-ONLY.txt`** (kept as `.txt` and imported
nowhere, so the shipped application contains no vulnerable path).

The affected flow is **DF1 → DF3 → DF4** of the Task 1 diagram: student credentials cross
trust boundary A into the web tier, reach the authentication service, and are used to build
a database lookup at boundary B. The defect is that the value is still treated as trusted
once it has crossed A.

**Why it is unsafe.** The database is handed a single string in which instructions and data
are indistinguishable. The parser has no way to know which characters the developer wrote
and which arrived in the request, so any SQL metacharacter in the input is parsed as syntax.
On the login path this converts an identity test into a condition the database evaluates as
always true, and the first row of the table is returned as an authenticated user — an
authentication bypass and a bulk disclosure in one step.

## 2.2 How parameterisation separates data from code

A prepared statement is sent to the database in **two separate transmissions**. First the
SQL text goes across with `?` placeholders in place of every value; the server parses it,
validates the syntax and fixes the execution plan at that moment. Only afterwards are the
values sent, over a distinct part of the protocol, and bound into the already-parsed plan as
typed literals.

Because parsing has finished before the first byte of user data arrives, nothing in that
data can add a clause, close a quotation, terminate a statement or start a new one. A value
consisting entirely of SQL keywords is compared as a seventeen-character string, matches
nothing, and the query returns zero rows. This is a *structural* guarantee, not a filter:
there is no blocklist to keep current and no encoding to get wrong, which is why escaping
and input sanitisation are not acceptable substitutes.

In PostgreSQL this two-stage exchange is the **extended query protocol**
(`Parse` → `Bind` → `Execute`), which the `pg` driver uses whenever a statement carries
bound values. The simple protocol, which sends one string and permits several commands in
it, is never used for anything built from request data.

Two supporting measures provide defence in depth:

- **One command per parameterised call.** The extended query protocol accepts exactly one
  statement per call, so a query carrying a bound value cannot be extended into a stacked
  query — PostgreSQL rejects it with *cannot insert multiple commands into a prepared
  statement*. This is asserted by a test. State the scope precisely if asked: the guarantee
  applies to calls that carry parameters, which is every statement in this project that is
  built from request data.
- **Least-privilege database role** — the application connects as `ift542_app`, a plain
  `LOGIN` role with no `SUPERUSER` and no `CREATEROLE`, holding only `SELECT`, `INSERT`,
  `UPDATE` and `DELETE` on its own schema. It cannot read `pg_authid`, use `COPY ... FROM
  PROGRAM`, or touch any other database on the cluster.

## 2.3 Input validation (activity 12)

`src/security/validator.js` validates every authentication input for **type, length and
format** before it reaches any other layer. Each validator returns
`{ ok, value }` or `{ ok, error }`, so a rejection can be logged without ever writing the
offending value to the log.

| Input | Type check | Length | Format |
|-------|-----------|--------|--------|
| Email | must be a primitive string — objects with a `toString` are rejected, not coerced | ≤ 254 | RFC-shaped pattern, lower-cased and trimmed |
| Password | string | 12–128 | at least 3 of: lower, upper, digit, symbol |
| Matric no. | string | 6–24 | alphanumeric and hyphen only |
| Course code | string | — | 2–4 letters, optional space, 3 digits |
| Identifier | numeric | — | positive 32-bit integer |
| TOTP code | string | 6 | digits only |

**Generic errors.** Every failure on the login path — malformed email, unknown account,
disabled account, wrong password — returns the identical message, *Invalid email or
password.*, with no database, driver or stack detail. A dummy verification is performed when
the account does not exist so that response timing does not distinguish the two cases either.

## 2.4 Password storage (activity 13)

`src/security/password.js`. Default **Argon2id**, `m = 19456 KiB`, `t = 2`, `p = 1` (the
OWASP baseline), with a **scrypt** fallback on `node:crypto` for machines where the native
Argon2 binding cannot be built. Both produce a self-describing encoded string containing the
algorithm, its parameters, a per-password random salt and the digest, so no plaintext and no
unsalted digest ever reaches the database.

Retrieval and verification are separated exactly as the assignment requires: the account is
**fetched by identifier** with a bound parameter, then the password is **verified in
application code** by the library's own comparison function. The password is never sent to
the database and never appears in a `WHERE` clause.

Legacy formats are handled explicitly — a column that is not a recognised modern hash returns
`false` from `verifyPassword`, so a plaintext row inherited from a prototype can never
authenticate.

## 2.5 Additional authentication controls (activity 14)

Five were implemented; the assignment requires two.

1. **Rate limiting** — `src/security/rateLimiter.js`. Failures are counted per email *and*
   per source address in a sliding window (`LOGIN_WINDOW_MINUTES`, default 15).
2. **Temporary lockout** — after `LOGIN_MAX_ATTEMPTS` (default 5) the account is refused for
   `LOGIN_LOCKOUT_MINUTES` (default 15) with HTTP 429 and a `Retry-After` header. The
   response wording does not reveal whether the account exists, so the lockout is not an
   enumeration oracle.
3. **MFA for privileged accounts** — RFC 6238 TOTP (`src/security/totp.js`), required for
   any role in `MFA_REQUIRED_ROLES`. After a correct admin password the session holds only a
   *pending* identifier, not an authenticated user; the second factor must succeed within
   five minutes. Codes are compared in constant time with ±1 step of clock tolerance.
4. **Session-ID regeneration** — `src/security/session.js`. A new identifier is issued at
   every privilege change (password step, MFA step, logout), which closes session fixation.
5. **Session timeouts** — idle (20 min) and absolute (120 min), enforced server-side on every
   request rather than by cookie expiry alone. Cookies are `HttpOnly`, `SameSite=Lax` and
   `Secure` in production.

## 2.6 Reproducible tests (activity 15)

```bash
npm test          # 38 tests: 13 unit + 25 integration
npm run test:unit # the 13 that need no database
```

| Requirement | Test | File |
|-------------|------|------|
| Valid login works | `valid credentials authenticate and start a session` | `tests/integration.auth.test.js` |
| Invalid credentials rejected | `invalid password is rejected with a generic message` | same |
| No user enumeration | `unknown account produces the identical response` | same |
| Unsafe input does not change query meaning | `metacharacter input in the login form never authenticates`, `metacharacter input is bound as data`, `LIKE wildcards stay inside the bound value`, `the schema is intact after every case above` | `tests/integration.injection.test.js` |
| Stacked statements impossible | `a parameterised call cannot be extended into a stacked query` | same |
| Stored passwords are not plaintext | `stored credentials are hashes, not plaintext` | `tests/integration.auth.test.js` |
| Hashes are salted and unique | `password hash is salted, algorithm-tagged and never plaintext` | `tests/unit.security.test.js` |
| Lockout engages | `repeated failures trigger a temporary lockout` | `tests/integration.auth.test.js` |
| Session regenerated on login | asserted inside the valid-login test | same |
| MFA gates the admin account | `a privileged account is held at the second factor` | same |

The injection tests are **defensive assertions, not attack tooling**: each submits ordinary
text that happens to contain SQL metacharacters and asserts the application treats it as a
literal value, then re-checks that every table still exists and every row count is unchanged.
Nothing is directed at any system other than the local test database.

## 2.7 Evidence to attach for Task 2

| Evidence | File | How to produce it |
|----------|------|-------------------|
| Before/after code excerpts with paths | `docs/before-after/legacy-login-REFERENCE-ONLY.txt` + §2.1 | Paste both sides into the report |
| Hashed passwords in the database | `evidence/04_password_hashes.png` | Run the redacted query in §2.8 and screenshot it |
| Auth control configuration | `evidence/05_env_config.png` | Screenshot `.env.example` (never your real `.env`) |
| Test results | `evidence/06_npm_test.png` | Screenshot the full `npm test` output |
| Lockout in action | `evidence/07_lockout.png` | Six wrong passwords in the browser, screenshot the 429 page |

## 2.8 Redacted query for the password-hash screenshot

Shows the storage format without exposing a usable credential:

```sql
SELECT id,
       LEFT(email, 2) || '****@' || SPLIT_PART(email, '@', 2) AS email_redacted,
       role,
       SPLIT_PART(password_hash, '$', 2)                      AS algorithm,
       LENGTH(password_hash)                                  AS hash_length,
       LEFT(password_hash, 26) || '...[REDACTED]'             AS hash_prefix
  FROM users;
```
