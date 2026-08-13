# Task 1 — STRIDE Threat Model and Risk Assessment

**System under assessment:** Student Registration Web Application (isolated localhost lab)
**Assessor:** _[your name]_ · **Matric no.:** _[MATRICNO]_ · **Date:** _[date]_

---

## 1.1 Data-flow diagram

The diagram below is written in Mermaid. Render it at <https://mermaid.live>, export a PNG,
and save it as `evidence/01_dfd.png` for the report.

```mermaid
flowchart LR
  subgraph INTERNET["Trust boundary A — Untrusted network"]
    STU([External entity: Student])
    ADM([External entity: Administrator])
    MAT[(External service: Course-material host<br/>allowlisted only)]
  end

  subgraph APPHOST["Trust boundary B — Application host (127.0.0.1)"]
    WEB[["Process 1: Express web tier<br/>TLS termination, headers, CSP"]]
    AUTH[["Process 2: Authentication service<br/>Argon2id, lockout, TOTP"]]
    REG[["Process 3: Registration service<br/>profile, courses, enrolments"]]
    UPL[["Process 4: Document service<br/>type + magic-byte validation"]]
    PRV[["Process 5: URL preview service<br/>SSRF guard"]]
  end

  subgraph DATA["Trust boundary C — Data tier"]
    DB[("Data store 1: PostgreSQL<br/>users, courses, enrolments,<br/>documents, login_attempts")]
    FS[("Data store 2: storage/uploads<br/>outside the web root")]
    LOG[("Data store 3: storage/logs<br/>security.log")]
  end

  STU -->|DF1 credentials over HTTPS| WEB
  ADM -->|DF2 credentials + TOTP| WEB
  WEB -->|DF3 validated login request| AUTH
  AUTH -->|DF4 parameterised SELECT by email| DB
  AUTH -->|DF5 attempt record| DB
  AUTH -->|DF6 session cookie| STU
  STU -->|DF7 profile / enrolment POST + CSRF token| WEB
  WEB -->|DF8 validated command| REG
  REG -->|DF9 parameterised INSERT / UPDATE| DB
  STU -->|DF10 multipart upload| UPL
  UPL -->|DF11 renamed file, mode 600| FS
  UPL -->|DF12 metadata row| DB
  STU -->|DF13 URL to preview| PRV
  PRV -->|DF14 pinned-IP GET, allowlisted host only| MAT
  WEB -->|DF15 security events| LOG
  ADM -->|DF16 course + enrolment management| REG
```

**Trust boundaries.**
**A** separates the untrusted browser and the untrusted internet from the application host —
every byte crossing it is attacker-controlled and must be validated.
**B** separates the application processes from the data tier; the application authenticates to
PostgreSQL as a least-privilege role that is not a superuser and holds only DML rights on its
own schema.
**C** contains data at rest: the database, the upload directory (deliberately outside the
statically served path) and the security log.

---

## 1.2 STRIDE worksheet

Each threat is specific to a data flow in the diagram above.

| ID | STRIDE category | Data flow | Application-specific threat |
|----|-----------------|-----------|------------------------------|
| T1 | **S**poofing | DF1, DF6 | An attacker guesses or credential-stuffs a student account, or replays a captured session cookie, and acts as that student. |
| T2 | **T**ampering | DF7, DF8, DF9 | A malicious page causes the logged-in student's browser to submit a course-registration or profile-update request the student never intended (CSRF), altering enrolment records. |
| T3 | **R**epudiation | DF15 | A student withdraws from a course after the deadline and denies doing so; with no attributable, tamper-evident record the department cannot establish who performed the action. |
| T4 | **I**nformation disclosure | DF4, DF10 | Unsafe SQL construction on the login path lets a crafted identifier alter the query's meaning and return rows belonging to other students, exposing names, matric numbers and password material. |
| T5 | **D**enial of service | DF1, DF5 | Automated repeated login attempts against one account or the whole user table exhaust CPU on password hashing and lock legitimate students out during registration week. |
| T6 | **E**levation of privilege | DF16 | A student calls an administrative route directly (or manipulates a role value held client-side) and gains the ability to open, close or create courses. |
| T7 | Information disclosure (2) | DF13, DF14 | The URL-preview feature is pointed at an internal address — loopback, the private LAN or a cloud metadata endpoint — and the server fetches and returns internal content on the attacker's behalf (SSRF). |
| T8 | Tampering (2) | DF10, DF11 | A student uploads a file with a permitted extension but executable content, or a name containing path traversal, and reaches a location from which the server may execute or serve it. |

---

## 1.3 Risk register

Likelihood and impact are scored 1–5. **Risk = Likelihood × Impact.**
Bands: 1–6 Low · 7–12 Medium · 13–19 High · 20–25 Critical.

| ID | Threat (short) | L | I | Risk | Priority | Control(s) applied | Control type | Residual L | Residual I | Residual risk |
|----|----------------|---|---|------|----------|--------------------|--------------|-----------|-----------|---------------|
| T4 | SQL injection on login | 5 | 5 | **25** | 1 | Parameterised statements throughout (extended query protocol, one command per call); input validation; least-privilege DB role | Preventive | 1 | 5 | **5** |
| T6 | Privilege escalation to admin | 4 | 5 | **20** | 2 | Server-side role check on every admin route; role read from the server session only; TOTP second factor for admins; denial logged | Preventive + detective | 1 | 5 | **5** |
| T1 | Account takeover / session replay | 4 | 5 | **20** | 3 | Argon2id hashing; generic errors; lockout; session-ID regeneration; HttpOnly + SameSite=Lax + Secure cookies; idle and absolute timeouts | Preventive | 2 | 5 | **10** |
| T7 | SSRF via URL preview | 3 | 5 | **15** | 4 | Scheme and host allowlist; DNS resolution with private/loopback/metadata range checks; pinned-IP connection; no redirects; size and time caps | Preventive | 1 | 4 | **4** |
| T2 | CSRF on registration / profile | 4 | 3 | **12** | 5 | Per-session synchroniser token compared in constant time; Origin check; SameSite=Lax | Preventive | 1 | 3 | **3** |
| T5 | Login-flood denial of service | 4 | 3 | **12** | 6 | Sliding-window attempt counting; temporary lockout with `Retry-After`; bounded body size; tuned Argon2 cost | Preventive + corrective | 2 | 3 | **6** |
| T8 | Malicious document upload | 3 | 4 | **12** | 7 | MIME + extension allowlist cross-checked against magic bytes; server-generated UUID filename; storage outside the web root; served only as an attachment with `nosniff` | Preventive | 1 | 3 | **3** |
| T3 | Repudiation of an enrolment change | 3 | 3 | **9** | 8 | Structured security log with actor, action, route, timestamp and session reference; pseudonymised subject; append-only file | Detective | 2 | 2 | **4** |

---

## 1.4 Justification for the three highest-priority risks

**T4 — SQL injection on the login path (25, Critical).**
Rated maximum on both axes. Likelihood is 5 because the login form is the single most
frequently probed endpoint on any student portal and requires no account to reach; automated
scanners test it by default. Impact is 5 because a query whose meaning can be altered on the
authentication path yields authentication bypass and bulk disclosure of the `users` table in
the same step, which is a confidentiality and integrity failure across every account at once.
The control is preventive and structural rather than filter-based: every statement in
`src/repositories/` is sent with bound parameters, so the statement's syntax tree is fixed
before any user value is attached. Residual risk is 5 — likelihood falls to 1 because no
code path concatenates input into SQL, while impact necessarily stays at 5 because a future
regression would be equally severe. That residual is **accepted** on the condition that the
injection test suite (`tests/integration.injection.test.js`) runs on every change; the
accepted component is the risk of a future regression, not of the current code.

**T6 — Elevation of privilege to administrator (20, Critical).**
Likelihood 4: administrative URLs are guessable (`/admin/courses`), and the classic failure —
enforcing authorisation only by hiding navigation links — is extremely common in student
projects, so an attacker who simply types the path succeeds. Impact 5: an attacker with
administrative rights can open a closed course, alter capacity or view every student's
enrolment record, which corrupts the integrity of the registration exercise itself.
Controls are layered: the role is read only from server-side session state, every
administrative route carries an explicit role check, a second factor is required for
privileged accounts, and each denial is logged. Residual risk 5, **accepted**: impact cannot
be reduced further without removing the administrative function, and likelihood is already
at the floor given that authorisation is enforced server-side on every route.

**T1 — Account takeover and session replay (20, Critical).**
Likelihood 4: students reuse passwords across services, so credential stuffing is realistic,
and session fixation is trivially exploitable if the session identifier survives the
privilege change at login. Impact 5: a stolen student session exposes personal data and
allows enrolment changes attributable to the victim, which also drives T3. Controls span the
whole credential lifecycle — Argon2id storage, a uniform error message and comparable
response timing for every failure mode so the form cannot be used to enumerate accounts,
attempt throttling, session-ID regeneration on login, and cookie flags that keep the
identifier out of JavaScript and off cross-site requests. Residual risk 10 (Medium) is the
highest remaining figure in the register and is **accepted with justification**: likelihood
stays at 2 rather than 1 because password reuse is a user behaviour outside the
application's control, and the compensating measures are detective — failed-login and
lockout events are recorded and reviewable. The register recommends organisation-wide MFA
for student accounts as the next reduction step; it is out of scope for this lab because
it requires enrolment infrastructure the prototype does not have.

---

## 1.5 Evidence to attach for Task 1

| Evidence | File | How to produce it |
|----------|------|-------------------|
| Data-flow diagram with trust boundaries | `evidence/01_dfd.png` | Paste the Mermaid block into <https://mermaid.live> and export PNG |
| STRIDE worksheet | Table 1.2 above, plus `evidence/02_stride_worksheet.png` | Screenshot of the rendered table |
| Risk register | Table 1.3 above, plus `evidence/03_risk_register.png` | Screenshot of the rendered table |
| Top-three justification | Section 1.4 | Copy into the report body |
