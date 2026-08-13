# Technical Report Outline — 8–12 pages excluding appendices

Follow the three task headings, as the brief requires. Page budget assumes 11pt, single
spacing, figures inline. Marks are 14 / 13 / 13, so give Task 1 slightly more room.

| § | Section | Pages | Content | Source |
|---|---------|-------|---------|--------|
| — | Title page | — | Title, name, matric no., course, date, "isolated lab" statement | — |
| 0 | Executive summary | 0.5 | System assessed, method (STRIDE + L×I), how many threats, how many controls, the headline residual-risk position | — |
| 1 | **Task 1 — Threat model** | **4** | | `docs/TASK1_threat_model.md` |
| 1.1 | System and scope | 0.5 | What the application does, the lab restriction | — |
| 1.2 | Data-flow diagram | 1 | Figure 1 with the three trust boundaries; one paragraph explaining each boundary | `evidence/01_dfd.png` |
| 1.3 | STRIDE worksheet | 1 | Table 1 — eight threats, one per category minimum, each tied to a data flow | §1.2 |
| 1.4 | Risk register | 1 | Table 2 — L, I, score, priority, control, control type, residual | §1.3 |
| 1.5 | Top three justification | 0.5 | Why those three, why those scores, what remains accepted and on what condition | §1.4 |
| 2 | **Task 2 — Auth and SQL injection** | **3.5** | | `docs/TASK2_authentication_sqli.md` |
| 2.1 | The unsafe pattern | 0.75 | Before excerpt with file path; why it is unsafe; affected data flow | `docs/before-after/` |
| 2.2 | Remediation | 0.75 | After excerpt with file path; parameterisation; one command per parameterised call; least-privilege role | §2.1–2.2 |
| 2.3 | How parameterisation separates data from code | 0.5 | The two-transmission explanation, in your own words | §2.2 |
| 2.4 | Validation and generic errors | 0.5 | Validation table; uniform error and equalised timing | §2.3 |
| 2.5 | Password storage | 0.5 | Argon2id parameters; fetch-by-identifier then verify; Figure 2 redacted hashes | §2.4, `evidence/04` |
| 2.6 | Additional controls | 0.25 | Lockout, MFA, session regeneration | §2.5 |
| 2.7 | Test results | 0.25 | Table mapping requirement → test; Figure 3 test output | §2.6, `evidence/06` |
| 3 | **Task 3 — Defences, IR, ethics** | **3.5** | | `docs/TASK3_defences_ir_ethics.md` |
| 3.1 | XSS | 0.5 | Field protected, three layers, CSP directives, Figure 4 | §3.1, `evidence/10` |
| 3.2 | CSRF | 0.5 | Token mechanism, why SameSite=Lax not Strict, Origin check, Figure 5 | §3.2, `evidence/11` |
| 3.3 | SSRF | 0.75 | Nine-step guard table, blocked ranges, DNS rebinding, Figure 6 | §3.3, `evidence/12` |
| 3.4 | Misconfiguration | 0.5 | Configuration table, headers, secrets, dependency status | §3.4, `evidence/08, 09` |
| 3.5 | Logging | 0.5 | Who/what/when design, minimisation, sample record | §3.5, `evidence/13` |
| 3.6 | Incident response | 0.5 | Six stages summarised; the simulated incident and its timeline | `RUNBOOK`, `INCIDENT_RECORD` |
| 3.7 | Ethics | 0.25 | Scope, fictitious data, no tooling, legal basis; refer to the signed declaration | `ETHICS_DECLARATION.md` |
| 4 | Conclusion | 0.5 | Risk reduced from X to Y; what remains accepted and why; what you would do next | — |
| — | References | — | OWASP ASVS / Top Ten, RFC 6238, Argon2 (RFC 9106), Cybercrimes Act 2015 | — |
| — | Appendices (not counted) | — | Full code excerpts, complete log extract, all screenshots, `npm audit` output | `evidence/` |

**Marker-pleasing habits**

- Number every figure and table and refer to each by number in the body. An unreferenced
  screenshot earns nothing.
- For each control, state *what the attacker could do, what you changed, and how you proved
  it* — the proof is where marks are usually lost.
- Quantify: "risk reduced from 25 to 5 (Critical → Low)" beats "the risk is now lower".
- Explain accepted residual risk explicitly. The brief asks for it, and a stated acceptance
  with a condition attached reads as engineering judgement rather than an omission.
