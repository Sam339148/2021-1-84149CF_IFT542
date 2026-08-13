# Task 3 — Web Defences, Incident Response and Ethics

---

## 3.1 Cross-site scripting (activity 20)

**Protected field:** the student *bio*, entered at `/profile` and displayed on `/dashboard`.
This is the classic stored-XSS sink: attacker-controlled text written by one user and
rendered in another user's browser.

**Three layers, each independently sufficient:**

1. **Safe templating by default.** Views are EJS. Every interpolation of user data uses
   `<%= %>`, which HTML-escapes `& < > " '`. The raw form `<%- %>` appears only for
   `include()` of trusted partials and is never applied to user data anywhere in the project.
2. **Contextual output encoding.** `src/security/encode.js` supplies the encoders EJS cannot
   infer: `encodeHtml` for element and attribute context, `encodeJs` for JavaScript string
   literals (escaping `<` and `>` so a payload cannot break out of a script block), and
   `safeHref`, which downgrades any URL that is not `http:` or `https:` to an inert `#` —
   this is what stops `javascript:` and `data:` links.
3. **Restrictive Content-Security-Policy.** Set in `src/app.js` via helmet with a fresh
   per-response nonce:

   ```
   default-src 'self'; script-src 'self' 'nonce-<random>'; style-src 'self';
   img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none';
   base-uri 'none'; form-action 'self'; frame-ancestors 'none'
   ```

   `'unsafe-inline'` and `'unsafe-eval'` are absent, so injected inline script does not
   execute even if an encoding defect were ever introduced. `object-src 'none'` removes
   plugin vectors, `base-uri 'none'` blocks `<base>` hijacking, and `frame-ancestors 'none'`
   prevents framing.

**Test:** *a bio containing markup is stored literally and rendered encoded* — posts markup
to `/profile`, then asserts the dashboard contains `&lt;script&gt;` and never the live tag.

## 3.2 Cross-site request forgery (activity 21)

**Protected operations:** profile update, course registration, course withdrawal, document
upload, logout and all administrative writes — every state-changing route in the application.

**Mechanism** (`src/security/csrf.js`): the synchroniser-token pattern. One 32-byte random
token per session is embedded in every form as `_csrf` and compared against the session copy
with `crypto.timingSafeEqual` on each `POST`, `PUT`, `PATCH` and `DELETE`. Length is checked
first so the comparison cannot throw. A rejection returns 403 and writes a `csrf.rejected`
event.

**SameSite behaviour:** the session cookie is `SameSite=Lax`, so it is not attached to a
cross-site form submission at all — an attacker's page cannot even reach an authenticated
context. `Lax` rather than `Strict` is chosen deliberately: `Strict` would break ordinary
top-level navigation into the portal from an email or the department site, and the token
already covers what `Lax` permits. An **Origin check** rejects any request whose `Origin`
header is present and does not match the application's own origin.

**Tests:** POST without a token → 403; POST carrying another session's token → 403;
POST with a foreign `Origin` → 403; and in each case the state is confirmed unchanged.

## 3.3 Server-side request forgery (activity 22)

**Feature:** `/preview` fetches the page title of a course-material URL — a realistic
"import from a link" function and a textbook SSRF sink.

**Guard** (`src/security/urlGuard.js`), applied in order, all before any byte leaves the
process:

| # | Check | Rejection reason |
|---|-------|------------------|
| 1 | Scheme must be `http:` or `https:` | `scheme_not_allowed` — blocks `file:`, `gopher:`, `ftp:` |
| 2 | No credentials embedded in the URL | `credentials_in_url` |
| 3 | Port must be 80 or 443 | `port_not_allowed` — blocks internal service ports |
| 4 | Host must be on `PREVIEW_ALLOWED_HOSTS` | `host_not_on_allowlist` |
| 5 | IP literals are range-checked before anything else | `blocked_ip_literal` |
| 6 | **Every** resolved A/AAAA record is range-checked | `resolves_to_blocked_range` |
| 7 | Connection opened to the **validated IP**, with SNI preserved | defeats DNS rebinding |
| 8 | Redirects are not followed | `redirect_not_followed` |
| 9 | Content-Type, size cap and timeout enforced | `content_type_not_allowed`, `response_too_large`, `timeout` |

**Blocked ranges:** `0.0.0.0/8`, `10/8`, `100.64/10` (CGNAT), `127/8` (loopback),
`169.254/16` — which includes the **`169.254.169.254` cloud metadata address** —
`172.16/12`, `192.0.0/24`, `192.168/16`, `198.18/15`, multicast and reserved space; and for
IPv6 `::`, `::1`, `fe80::/10`, `fc00::/7`, multicast and IPv4-mapped forms.

An allowlisted host is refused if it resolves into a private range, which is the
DNS-rebinding case: allowlisting alone is not enough, because the attacker may control the
DNS answer for a name that is on the list.

**Testing was performed only against localhost.** The unit test injects a stub resolver so
no third-party name is ever queried; the integration test submits loopback, `localhost`,
`[::1]`, the metadata address, a `file:` URL and an off-allowlist host, and asserts each is
rejected with 400.

## 3.4 Security misconfiguration (activity 23)

| Area | Measure | Where |
|------|---------|-------|
| Debug output | Generic error page with a random reference; stack traces and driver messages go to the server log only | `src/middleware/errors.js` |
| Default credentials | None ship. All accounts are created by `database/seed.js` from `.env` values | `database/seed.js` |
| Secret management | Everything in `.env`, which is git-ignored; `.env.example` holds placeholders only. Production start-up **fails fast** if the session secret is short or the DB password is empty | `src/config.js`, `.gitignore` |
| Stack disclosure | `x-powered-by` disabled | `src/app.js` |
| Security headers | CSP, HSTS (production), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP, CORP, `Permissions-Policy`, `Cache-Control: no-store` | `src/app.js` |
| Network exposure | Server binds to `127.0.0.1` only, per the authorised-lab restriction | `src/server.js` |
| Request limits | Body capped at 32 kB; uploads at 2 MB, one file | `src/app.js`, `src/security/uploads.js` |
| File storage | Uploads stored outside the statically served path, mode `0600`, UUID filenames, served only as `attachment` with `nosniff` | `src/security/uploads.js`, `src/routes/student.js` |
| Database privileges | Application role is not a superuser and is limited to DML on its own schema | README §4 |

**Dependency status.** Eight direct dependencies, all current major versions. Record the
audit for your evidence folder:

```bash
npm audit --omit=dev > evidence/08_npm_audit.txt
npm ls --depth=0        >> evidence/08_npm_audit.txt
```

State the result in the report, including a clean one. If an advisory appears, note the
package, severity, whether the affected code path is reachable from this application, and
your remediation or acceptance decision.

## 3.5 Security logging (activity 24)

`src/security/logger.js` writes newline-delimited JSON to `storage/logs/security.log`.

**Who / what / when, without secrets or unnecessary personal data:**

- **Who** — `actor_id` (internal integer) and `actor_ref`, an HMAC-SHA256 pseudonym of the
  email truncated to 12 hex characters. The pseudonym is stable, so repeat offenders can be
  correlated, but the address itself is never written.
- **What** — `event`, `method`, `route`, `outcome`, `reason`, plus a hashed `session_ref`.
- **When** — ISO-8601 UTC timestamp.
- **Client** — IP with the final octet (or last hextet) zeroed.

A deny-list scrubs any field whose name matches `pass|secret|token|authorization|cookie|otp|code|hash|key`,
and values over 200 characters are truncated, so an oversized submission cannot flood the log.

**Events generated:** `auth.login_failed`, `auth.login_success`, `auth.locked_out`,
`auth.mfa_required`, `auth.mfa_failed`, `auth.logout`, `authz.denied`, `validation.rejected`,
`csrf.rejected`, `ssrf.blocked`, `upload.rejected`, `upload.accepted`, `enrolment.denied`,
`session.expired`, `app.error`.

**Sample record** (real output, safe to reproduce in the report):

```json
{"ts":"2026-08-10T09:44:05.348Z","event":"validation.rejected","outcome":"denied",
 "actor_id":null,"actor_ref":null,"role":"anonymous","ip":"127.0.0.0","method":"POST",
 "route":"/login","session_ref":"s_5b2f70cfd7","field":"email",
 "reason":"Enter a valid email address."}
```

A test asserts that no password, no raw email address and no MFA secret appears anywhere in
the log file.

## 3.6 Evidence to attach for Task 3

| Evidence | File | How to produce it |
|----------|------|-------------------|
| CSP and security headers | `evidence/09_headers.png` | Browser DevTools → Network → any page → Response Headers |
| XSS neutralised | `evidence/10_xss_encoded.png` | Save markup in your bio, screenshot the dashboard **and** View-Source showing `&lt;script&gt;` |
| CSRF rejection | `evidence/11_csrf_403.png` | Screenshot the 403 page and the matching `csrf.rejected` log line |
| SSRF rejections | `evidence/12_ssrf_blocked.png` | Screenshot `/preview` refusing loopback and the metadata address |
| Dependency status | `evidence/08_npm_audit.txt` | Commands in §3.4 |
| Redacted log extract | `evidence/13_security_log.txt` | `tail -40 storage/logs/security.log` |
| Test results | `evidence/06_npm_test.png` | Full `npm test` output |
| Incident record | `docs/INCIDENT_RECORD.md` | Complete the template after the walkthrough in README §7 |
| Runbook | `docs/RUNBOOK_incident_response.md` | Attach as-is |
| Signed ethics declaration | `docs/ETHICS_DECLARATION.md` | Print, sign, scan to `evidence/14_ethics_signed.pdf` |
