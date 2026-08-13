# Student Registration Web Application — Hardened Build
### IFT 542 Practical Assignment · Federal University of Technology, Minna

> **Authorised-lab restriction.** This application binds to `127.0.0.1` only. All testing
> described here is performed against this local instance. Do not point any part of it at
> FUT Minna systems, public websites or third-party services. All data is fictitious.

---

## 1. What this is

A minimal but complete Student Registration Web Application — student login, profile
updates, course registration, document upload, administrative course and enrolment
management — built with the Task 2 and Task 3 controls in place from the start, plus the
threat model, tests, logging, runbook and ethics declaration the assignment requires.

**Stack:** Node.js 20+ · Express 4 · **PostgreSQL 13+** · EJS · Argon2id.

> **Confirm the stack with your lecturer.** The brief permits "PHP and MySQL, or another
> approved server-side stack". Node + Express + PostgreSQL is a mainstream server-side stack
> and every required control maps onto it directly, but PHP and MySQL are the only options
> named explicitly. Get the approval in writing before you submit.

## 2. Requirements

| Requirement | Version | Check |
|-------------|---------|-------|
| Node.js | 20 or newer (22 recommended) | `node -v` |
| npm | 9 or newer | `npm -v` |
| PostgreSQL | 13 or newer | `psql --version` |

On Windows, install PostgreSQL from <https://www.postgresql.org/download/windows/>. The
installer registers a Windows service that starts automatically and includes **pgAdmin 4**,
which you can use for the database screenshots. Install Node separately from
<https://nodejs.org>.

Check the service is up before you continue:

```powershell
Get-Service postgresql*          # Status should be Running
Test-NetConnection 127.0.0.1 -Port 5432    # TcpTestSucceeded : True
```

## 3. Setup — five commands

```bash
npm install                     # 1. install dependencies
cp .env.example .env            # 2. create your local config  (Windows: copy .env.example .env)
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"   # 3. paste into SESSION_SECRET
npm run db:reset                # 4. create schema + seed fictitious data
npm start                       # 5. run
```

Open <http://localhost:3000>.

Edit `.env` at step 3 and set at least `DB_USER`, `DB_PASSWORD` and `SESSION_SECRET`.
If the native Argon2 binding fails to build on your machine, set `PASSWORD_ALGO=scrypt` —
the application then uses the memory-hard scrypt implementation from `node:crypto` and
everything else, including all tests, still works.

## 4. Database account (least privilege)

Do not run the application as `root`. Create a scoped account:

Do not run the application as `postgres`. Connect as the superuser once (pgAdmin's Query
Tool, or `psql -U postgres`) and create a scoped role:

```sql
-- CREATEDB lets `npm run db:migrate` create the two databases on first run.
CREATE ROLE ift542_app LOGIN PASSWORD 'your-local-password' CREATEDB;
```

Then run the migration, which creates `ift542_registration` (and the test database) owned by
that role. The role is **not** a superuser: it has no `SUPERUSER`, no `CREATEROLE`, and no
rights over any other database on the cluster.

If your marker prefers the databases to be created by hand, do that instead and drop
`CREATEDB` from the role:

```sql
CREATE ROLE ift542_app LOGIN PASSWORD 'your-local-password';
CREATE DATABASE ift542_registration      OWNER ift542_app ENCODING 'UTF8';
CREATE DATABASE ift542_registration_test OWNER ift542_app ENCODING 'UTF8';
```

To demonstrate least privilege even more tightly, you can revoke schema-creation rights
after migrating, leaving the application with DML only:

```sql
\c ift542_registration
REVOKE CREATE ON SCHEMA public FROM ift542_app;
```

## 5. Test accounts — all fictitious

| Role | Email | Password | Notes |
|------|-------|----------|-------|
| Student | `student@lab.local` | `Lab-Student-Pass1!` | Amina Test Student, matric `2020-1-000001IT` |
| Student | `second.student@lab.local` | `Lab-Second-Pass1!` | For ownership / IDOR checks |
| Admin | `admin@lab.local` | `Lab-Admin-Pass1!` | **Requires a TOTP code** |

These are invented lab credentials defined in `.env.example`. They are not, and must not be,
real credentials for any system. Change them in `.env` if you prefer.

**Admin sign-in.** After the password step you are held at `/login/mfa`. Get the current code:

```bash
npm run totp
```

That prints the six-digit code and an `otpauth://` URI you can scan into Google
Authenticator or Authy if you would rather demonstrate it with a phone.

## 6. Commands

| Command | What it does |
|---------|--------------|
| `npm start` | Run the application on <http://localhost:3000> |
| `npm run dev` | Same, restarting on file changes |
| `npm run db:migrate` | Apply `database/schema.sql` |
| `npm run db:seed` | Load fictitious accounts, 5 courses, 1 enrolment |
| `npm run db:reset` | Drop, recreate and reseed |
| `npm test` | **38 tests** — rebuilds the test database, then runs unit + integration |
| `npm run test:unit` | The 13 tests that need no database |
| `npm run totp` | Print the current admin TOTP code |

`npm test` uses `DB_NAME_TEST` and never touches your development data.

## 7. Walking through each task

### Task 1 — Threat model (14 marks)
Everything is in **`docs/TASK1_threat_model.md`**: the data-flow diagram with three trust
boundaries, the STRIDE worksheet with eight threats (one per category, plus two extra), the
risk register with likelihood × impact scoring, controls, residual risk, and the written
justification for the top three.

**To do:** render the Mermaid diagram at <https://mermaid.live>, export PNG to
`evidence/01_dfd.png`, and put your name, matric number and date at the top. Read §1.4 and
be ready to defend the scores — a marker will ask why you rated likelihood as you did.

### Task 2 — Authentication and SQL injection (13 marks)
Read **`docs/TASK2_authentication_sqli.md`** alongside
**`docs/before-after/legacy-login-REFERENCE-ONLY.txt`**, which holds the unsafe pattern and
the shipped correction side by side with file paths.

**To do:**
1. `npm test` and screenshot the full output → `evidence/06_npm_test.png`
2. Run the redacted hash query in §2.8 in pgAdmin or `psql` →
   `evidence/04_password_hashes.png`
3. In the browser, enter a wrong password six times and screenshot the lockout page →
   `evidence/07_lockout.png`
4. Screenshot `.env.example` (never your real `.env`) → `evidence/05_env_config.png`
5. Learn §2.2 — "how parameterisation separates data from code" is the question most likely
   to be asked out loud

### Task 3 — Defences, incident response, ethics (13 marks)
Read **`docs/TASK3_defences_ir_ethics.md`**.

**To do:**
1. **XSS** — sign in as the student, put `<script>alert(1)</script>` in your bio, save, open
   the dashboard. Screenshot the page *and* View-Source showing `&lt;script&gt;` →
   `evidence/10_xss_encoded.png`
2. **Headers** — DevTools → Network → any page → Response Headers. Screenshot the CSP and
   the rest → `evidence/09_headers.png`
3. **CSRF** — with DevTools open, delete the hidden `_csrf` value from the profile form and
   submit. Screenshot the 403 and the matching `csrf.rejected` line in the log →
   `evidence/11_csrf_403.png`
4. **SSRF** — at `/preview` submit `http://127.0.0.1:3000/healthz`, then
   `http://169.254.169.254/latest/meta-data/`, then a host that is not on the allowlist.
   Screenshot each rejection → `evidence/12_ssrf_blocked.png`
5. **Dependencies** — `npm audit --omit=dev > evidence/08_npm_audit.txt`
6. **Logs** — `tail -40 storage/logs/security.log > evidence/13_security_log.txt`
   (Windows PowerShell: `Get-Content storage\logs\security.log -Tail 40 > evidence\13_security_log.txt`)
7. **Incident** — the lockout you triggered in Task 2 step 3 *is* your incident. Fill in
   `docs/INCIDENT_RECORD.md` with the real timestamps from your log
8. **Runbook** — attach `docs/RUNBOOK_incident_response.md` as-is
9. **Ethics** — print `docs/ETHICS_DECLARATION.md`, sign it, scan to
   `evidence/14_ethics_signed.pdf`

### The report
`docs/REPORT_OUTLINE.md` maps every required element to a section with a page budget, so the
8–12 page limit is spent where the marks are.

## 8. Before you submit

- [ ] Rename the project folder to `MATRICNO_IFT542` with your real matric number, `/` → `-`
      (e.g. `2020-1-000001IT_IFT542`)
- [ ] Delete `.env` and `node_modules/` from the archive — `.env.example` stays
- [ ] Confirm no real credential, key or token appears anywhere
- [ ] Confirm every screenshot is legible and referenced by number in the report
- [ ] Re-run `npm test` on a clean checkout and confirm 38/38
- [ ] Sign the ethics declaration

## 9. Where each control lives

| Control | File |
|---------|------|
| Parameterised queries | `src/repositories/*.js`, `src/db.js` |
| Password hashing (Argon2id / scrypt) | `src/security/password.js` |
| Input validation | `src/security/validator.js` |
| Rate limiting + lockout | `src/security/rateLimiter.js` |
| TOTP multi-factor | `src/security/totp.js` |
| Session regeneration + timeouts | `src/security/session.js` |
| CSRF tokens + Origin check | `src/security/csrf.js` |
| Output encoding | `src/security/encode.js`, `src/views/*.ejs` |
| CSP and security headers | `src/app.js` |
| SSRF guard | `src/security/urlGuard.js` |
| Upload validation | `src/security/uploads.js` |
| Security logging | `src/security/logger.js` |
| Authorisation gates | `src/middleware/auth.js` |
| Generic error handling | `src/middleware/errors.js` |

## 10. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `ECONNREFUSED 127.0.0.1:5432` | PostgreSQL is not running. Windows: `Start-Service postgresql*` in an elevated PowerShell, or start it from Services. Linux: `sudo service postgresql start` |
| `password authentication failed for user` | `DB_USER` / `DB_PASSWORD` in `.env` do not match the role from §4 |
| `database "ift542_registration" does not exist` | Run `npm run db:migrate` |
| `permission denied to create database` | Grant `CREATEDB` to the role, or create both databases by hand — see §4 |
| `argon2` fails to install | Set `PASSWORD_ALGO=scrypt` in `.env`; no other change needed |
| Tests fail with `Unknown database ..._test` | Grant rights on `ift542_registration_test` as shown in §4 |
| Port 3000 in use | Change `PORT` in `.env` and `APP_URL` to match |
| CSRF 403 on every form | `APP_URL` must match the address in the browser, including the port |
