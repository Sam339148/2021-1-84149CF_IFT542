# Incident Response Runbook — Student Registration Web Application

**Scope:** the isolated localhost lab instance · **Owner:** Application Security (student engineer)
**Review cycle:** each semester · **Version:** 1.0

---

### 1. Preparation
Keep the contact list current: application owner, database administrator, department IT,
data-protection contact. Confirm before each registration period that `storage/logs/security.log`
is being written, that `npm test` passes, that a database dump exists and restores, and that
`.env` is absent from version control. Maintain a labelled evidence folder and this runbook
where they can be reached without the application. Store an out-of-band contact channel in
case portal accounts are suspect.

### 2. Identification
**Triggers:** a spike in `auth.login_failed` or `auth.locked_out` against many accounts; any
`ssrf.blocked` or `csrf.rejected` cluster from one session reference; `authz.denied` on
`/admin/*` from a student role; `app.error` at unusual volume; a student report of an
enrolment they did not make.
**First actions:** record the discovery time and reporter. Confirm it is a real event, not a
test run. Classify severity using the Task 1 register — a credible SQL-injection or
privilege-escalation signal is Critical; a single blocked CSRF attempt is Low. Open an
incident record with a reference number and start a timeline. Do not restart the service or
clear logs yet; that destroys evidence.

### 3. Containment
*Short term:* disable the affected account (`UPDATE users SET is_active = FALSE WHERE id = $1`),
force session invalidation by rotating `SESSION_SECRET` and restarting, tighten
`LOGIN_MAX_ATTEMPTS`, or take the instance off the network — it already binds to loopback only.
*Evidence first:* copy `storage/logs/security.log` and take a database dump to read-only
storage before changing anything.
*Longer term:* if a credential path is implicated, rotate the database password and session
secret, and require a password reset for affected accounts.

### 4. Eradication
Establish root cause from the logs and the code path they identify — do not stop at the
symptom. Remove the defect (fix the query, the check or the configuration), then remove
anything the attacker left: unexpected rows, uploaded files, altered enrolments. Verify the
fix with a test that reproduces the failure and now passes, and add it to the suite so the
defect cannot return silently. Re-run `npm audit` and update any implicated dependency.

### 5. Recovery
Restore data from the last known-good dump if integrity is in doubt, and reconcile enrolments
against it. Re-enable accounts after credential reset. Return the service to normal in stages
and monitor `security.log` closely for at least one full registration cycle, watching for the
original indicators. Confirm with affected students that their records are correct. Declare
the incident closed only when the indicators have been absent for the agreed observation period.

### 6. Lessons learned
Hold a blameless review within five working days. Produce a written timeline: first
compromise, first detection, containment, recovery. Identify what detected it and what should
have. Update this runbook, the Task 1 risk register (re-score likelihood in light of a real
event) and the test suite. Assign each action an owner and a due date, and verify completion
at the next review. Retain the incident record for the department's stated retention period.

---

**Escalation:** Critical or High → notify the application owner and department IT immediately
and before containment. Any incident involving personal data → notify the data-protection
contact the same working day. Any suspicion that a system outside the lab is affected → stop,
escalate, and take no further technical action.
