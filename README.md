# VulnScope

**A web application security scanner for authorized OWASP Top 10 testing, written in pure Python.**

> **Authorized testing only.** Scan only systems you own or have written permission to test. VulnScope refuses any host that is not in its `--scope` allowlist (default: `localhost` and `127.0.0.1` only).

Exploiting public-facing applications is now the most common way attackers get in: the IBM X-Force Threat Intelligence Index 2026 reports a 44% rise in it. VulnScope automates the first pass of a web application penetration test:

1. It crawls the target: same-origin links and forms, up to a depth limit.
2. It tests every parameter it finds for injection and access control flaws.
3. It checks the configuration.
4. It writes a pentest-style report with severity, evidence, steps to reproduce, remediation and OWASP Top 10 and CWE references for each finding.

```
$ python -m vulnscope scan http://127.0.0.1:8000/
Risk CRITICAL: 15 findings from 51 requests (6 pages, 5 endpoints)
  [CRITICAL] SQL injection (error-based)                      http://127.0.0.1:8000/product [item]
  [CRITICAL] SQL injection (boolean-based)                    http://127.0.0.1:8000/stock [item]
  [HIGH    ] Exposed .env file (secrets)                      http://127.0.0.1:8000/.env
  [HIGH    ] Exposed Git repository metadata                  http://127.0.0.1:8000/.git/HEAD
  [HIGH    ] Exposed database backup                          http://127.0.0.1:8000/backup.sql
  [HIGH    ] Reflected cross-site scripting (XSS)             http://127.0.0.1:8000/search [q]
  [MEDIUM  ] Possible insecure direct object reference (IDOR) http://127.0.0.1:8000/profile [id]
  [MEDIUM  ] Open redirect                                    http://127.0.0.1:8000/login [next]
  ...
```

See the full report in [`docs/sample-report/report.md`](docs/sample-report/report.md).

## Checks

| Check | How it works | OWASP Top 10 2021 | CWE |
|---|---|---|---|
| SQL injection (error-based) | Appends a quote and looks for database error signatures (SQLite, MySQL, PostgreSQL, Oracle, MSSQL) that the normal page did not contain | A03 Injection | CWE-89 |
| SQL injection (boolean-based, blind) | Sends `AND 1=1` and `AND 1=2` variants. Flags a parameter when the true condition matches the original page and the false one does not | A03 Injection | CWE-89 |
| Reflected XSS | Injects a unique random marker such as `<vs3fa9c21b>` and flags it only if it comes back unencoded in an **HTML** response | A03 Injection | CWE-79 |
| Open redirect | Sends an external canary URL to redirect-style parameters (`next`, `url`, `return`…) and checks the `Location` header | A01 Broken Access Control | CWE-601 |
| IDOR hint | Changes numeric ID parameters by one and flags a different record returned with HTTP 200 and no access error | A01 Broken Access Control | CWE-639 |
| Sensitive files | Requests `.git/HEAD`, `.env`, SQL and config backups, and confirms each by its **content** so soft-404 pages are not reported | A01 Broken Access Control | CWE-538 |
| Directory listing | Looks for auto-index pages on crawled pages and common folders | A05 Security Misconfiguration | CWE-548 |
| Security headers | Checks for missing or weak CSP, X-Frame-Options and X-Content-Type-Options. HSTS is checked on HTTPS only, because browsers ignore it over HTTP | A05 Security Misconfiguration | CWE-693, CWE-1021, CWE-319 |
| Cookie flags | Checks `Set-Cookie` for HttpOnly, Secure and SameSite | A05 Security Misconfiguration | CWE-1004, CWE-614, CWE-1275 |
| Verbose errors | Passively scans every response for stack traces: Python, Java, PHP and .NET | A05 Security Misconfiguration | CWE-209 |

The IDOR check is a lead for manual testing, not proof. Confirming an IDOR needs two real accounts and an understanding of the business logic.

## Safety guardrails

- **Scope allowlist:** both the target and every single request are checked against `--scope`. An out-of-scope target exits with code 2 before any traffic is sent.
- **No redirect following:** an open redirect cannot pull the scanner onto another host.
- **Rate limiting:** `--rate` caps requests per second (default 10).
- **Non-destructive payloads:** only quotes, boolean conditions, a harmless marker and a canary URL. Nothing modifies or deletes data.
- **Authorization banner** on every run.

## Usage

Requires Python 3.10+. No third-party dependencies.

```bash
git clone https://github.com/farez998/vulnscope && cd vulnscope

# Start the bundled deliberately vulnerable demo app (binds to 127.0.0.1 only)
python demo/vuln_app.py            # vulnerable mode on http://127.0.0.1:8000
python demo/vuln_app.py --fixed    # the same app with every issue fixed

# Scan it
python -m vulnscope scan http://127.0.0.1:8000/ --out reports/demo

# Scan an authorized staging site, slowly, through Burp Suite
python -m vulnscope scan https://staging.example.com/ --scope staging.example.com \
    --rate 2 --proxy http://127.0.0.1:8080

# Run selected checks only, and fail a CI pipeline on high or critical findings
python -m vulnscope scan http://127.0.0.1:8000/ --checks sqli xss --fail-on high
```

Each scan writes `report.md`, `report.html`, `report.json` and `findings.csv`. The report includes an executive summary, a severity table, the OWASP categories affected, and for each finding the request, evidence, reproduction steps and remediation.

## Demo app

`demo/vuln_app.py` is a small store app built on `http.server` and SQLite. It has one example of every issue VulnScope checks for, including a real string-concatenated SQL query. Run it with `--fixed` and you get the secure version, which uses parameterized queries, output encoding, a redirect allowlist, an ownership check, security headers, secure cookies and generic error pages. Comparing the two modes shows both what each vulnerability looks like and how to fix it.

## Tests

```bash
python -m unittest discover -s tests -v
```

The 21 tests start the demo app on a free local port and check:

- every check against vulnerable mode
- **zero findings** against fixed mode (no false positives)
- scope refusal: CLI exit code, per-request blocking, no redirect following
- the report output
- the CLI `--fail-on` exit code

GitHub Actions runs them on Python 3.10 and 3.12.

## Roadmap

- [ ] POST form testing with CSRF token handling and authenticated scanning (session cookie or login script)
- [ ] Time-based blind SQL injection and stored XSS checks
- [ ] SSRF and path traversal checks
- [ ] Benchmark against OWASP Juice Shop and DVWA running locally
- [ ] SARIF output for GitHub code scanning

## Disclaimer

VulnScope is for education and **authorized** security testing only. Scanning systems without permission may be illegal (for example Criminal Code of Canada s.342.1 or the US CFAA). Automated findings must be verified manually; a clean scan does not mean an application is secure.

## License

MIT
