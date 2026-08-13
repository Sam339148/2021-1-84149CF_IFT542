# Incident Record — [INC-2026-001]

Complete this after the walkthrough in README §7. It is a **simulated** incident generated
against your own lab instance; state that plainly in the report.

| Field | Entry |
|-------|-------|
| Reference | INC-2026-001 |
| Reported by | _[your name]_ (automated detection — security log review) |
| Detected at | _[ISO-8601 timestamp from the log]_ |
| Classification | Credential-stuffing attempt against a student account |
| Severity | Medium (maps to T1 / T5 in the Task 1 register) |
| Systems affected | Localhost lab instance only; no external system involved |
| Personal data involved | None — fictitious lab accounts only |

## Timeline

| Time (UTC) | Stage | Action | Evidence |
|-----------|-------|--------|----------|
| _[t0]_ | Identification | Six consecutive `auth.login_failed` events for one subject reference from one masked address, followed by `auth.locked_out` | `evidence/13_security_log.txt` lines _[n–m]_ |
| _[t0+1m]_ | Identification | Confirmed as a genuine pattern, not a test run; severity set to Medium | this record |
| _[t0+2m]_ | Containment | Automatic temporary lockout already engaged (HTTP 429, `Retry-After` returned); log and database snapshot copied to the evidence folder | `evidence/07_lockout.png` |
| _[t0+5m]_ | Eradication | No defect found — the control behaved as designed; no attacker artefact present | `npm test` output |
| _[t0+20m]_ | Recovery | Lockout expired; account verified working with the correct credential; monitoring continued | `evidence/06_npm_test.png` |
| _[t0+1d]_ | Lessons learned | Actions recorded below | this record |

## Root cause
Repeated authentication attempts with incorrect credentials against a single account. No
application defect was involved; the throttling and lockout controls from Task 2, activity 14
detected and contained the attempt without operator action.

## Actions

| # | Action | Owner | Due | Status |
|---|--------|-------|-----|--------|
| 1 | Review whether `LOGIN_MAX_ATTEMPTS = 5` is right for registration week | _[you]_ | _[date]_ | Open |
| 2 | Add an alert when one address triggers three lockouts in an hour | _[you]_ | _[date]_ | Open |
| 3 | Re-score T1 likelihood at the next review now that an attempt has been observed | _[you]_ | _[date]_ | Open |
