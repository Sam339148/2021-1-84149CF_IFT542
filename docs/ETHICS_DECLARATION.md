# Ethics and Lawful Conduct Declaration

**Course:** IFT 542 — Information Systems Security
**Assignment:** Practical Assignment — Security Assessment and Hardening of a Student Registration Web Application
**Department of Information Technology, School of Information and Communication Technology,
Federal University of Technology, Minna**

---

I declare the following in respect of the work submitted under this assignment.

**1. Authorised scope.** All security testing was performed exclusively against the
application instance running on my own computer, bound to the loopback interface
`127.0.0.1`. I did not scan, probe, enumerate or test any system belonging to the Federal
University of Technology, Minna, any public website, or any third-party service. The
server-side request-forgery testing in Task 3 was conducted with a stubbed name resolver and
against loopback and private addresses only; no external host was contacted as part of any
test.

**2. Fictitious data.** Every account, name, matriculation number, email address, password
and document used in this submission is invented for the exercise. No real student record,
personal datum, or credential belonging to any living person appears in the code, database,
logs, screenshots or report.

**3. No reusable attack tooling.** I have not submitted exploit code, weaponised payloads or
any artefact whose purpose is to compromise a system. The unsafe pattern shown in the
before/after comparison is a non-executing reference excerpt included to demonstrate the
defect being corrected. The test cases assert that ordinary input containing SQL
metacharacters is rejected; they are defensive verification, not attack tools.

**4. Secrets and credentials.** No API key, production password, session token or private
key appears in this submission. Configuration values are supplied through an environment file
that is excluded from version control; only a placeholder example is included. Password
hashes shown as evidence are redacted.

**5. Responsible disclosure.** I understand that had I identified a genuine vulnerability in
a system I do not own, the lawful and professional course of action would have been to report
it privately to the system owner and to take no further technical action. I have not tested
any such system.

**6. Academic integrity.** This submission is my own work. Where I used external libraries,
documentation, published security guidance, or AI assistance, I have used them as tools and
references, I understand the code and the reasoning I am submitting, and I can explain and
defend every control implemented. Sources are acknowledged in the report.

**7. Legal awareness.** I am aware that unauthorised access to, or interference with, a
computer system is an offence under the Cybercrimes (Prohibition, Prevention, etc.) Act 2015
of the Federal Republic of Nigeria, and that authorisation for security testing must be
explicit, in writing, and scoped. My authorisation for this work extends only to the isolated
instance on my own machine.

---

Name: ______________________________________________

Matriculation number: ______________________________

Signature: _________________________________________

Date: ______________________________________________
