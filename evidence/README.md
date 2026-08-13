# Evidence folder

Name every file exactly as below — the report and the task documents reference these numbers.

| File | Task | What it must show |
|------|------|-------------------|
| `01_dfd.png` | 1 | Data-flow diagram with the three trust boundaries visible |
| `02_stride_worksheet.png` | 1 | The STRIDE table, all categories legible |
| `03_risk_register.png` | 1 | Risk register with L, I, score and residual columns |
| `04_password_hashes.png` | 2 | Redacted query output — algorithm and length visible, digest truncated |
| `05_env_config.png` | 2 | `.env.example` only. **Never** your real `.env` |
| `06_npm_test.png` | 2, 3 | Full `npm test` output with the 38/38 pass line |
| `07_lockout.png` | 2 | The 429 lockout page after repeated wrong passwords |
| `08_npm_audit.txt` | 3 | `npm audit --omit=dev` and `npm ls --depth=0` |
| `09_headers.png` | 3 | Response headers: CSP, nosniff, X-Frame-Options, Referrer-Policy |
| `10_xss_encoded.png` | 3 | Dashboard **and** View-Source showing `&lt;script&gt;` |
| `11_csrf_403.png` | 3 | The 403 page plus the matching `csrf.rejected` log line |
| `12_ssrf_blocked.png` | 3 | `/preview` rejecting loopback, metadata and an off-allowlist host |
| `13_security_log.txt` | 3 | Last ~40 log lines, showing masked IPs and pseudonymised subjects |
| `14_ethics_signed.pdf` | 3 | Signed and scanned ethics declaration |

**Before submitting, check every file for:** real email addresses, real matric numbers other
than your own, session cookie values, full password hashes, API keys, and any host that is
not localhost.
