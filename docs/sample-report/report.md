# Web Application Security Assessment: http://127.0.0.1:8000/

Generated 2026-12-19 12:11 UTC by vulnscope 0.1.0. Scope: 127.0.0.1, localhost. 51 requests, 5 endpoints, 6 pages crawled.

> Authorized testing only. This report was produced against a target in the approved scope.

## Executive summary

VulnScope identified 15 findings (2 critical, 4 high, 7 medium, 2 low) on http://127.0.0.1:8000/. Overall risk is CRITICAL. The most severe issues should be fixed first; each finding below includes reproduction steps and remediation.

| Severity | Count |
|---|---|
| CRITICAL | 2 |
| HIGH | 4 |
| MEDIUM | 7 |
| LOW | 2 |

**OWASP Top 10 categories affected:** A01:2021 Broken Access Control (5); A03:2021 Injection (3); A05:2021 Security Misconfiguration (7)

## Findings overview

| # | Severity | Finding | Location | OWASP | CWE |
|---|---|---|---|---|---|
| 1 | CRITICAL | SQL injection (error-based) | http://127.0.0.1:8000/product (item) | A03:2021 | CWE-89 |
| 2 | CRITICAL | SQL injection (boolean-based) | http://127.0.0.1:8000/stock (item) | A03:2021 | CWE-89 |
| 3 | HIGH | Exposed .env file (secrets) | http://127.0.0.1:8000/.env | A01:2021 | CWE-538 |
| 4 | HIGH | Exposed Git repository metadata | http://127.0.0.1:8000/.git/HEAD | A01:2021 | CWE-538 |
| 5 | HIGH | Exposed database backup | http://127.0.0.1:8000/backup.sql | A01:2021 | CWE-538 |
| 6 | HIGH | Reflected cross-site scripting (XSS) | http://127.0.0.1:8000/search (q) | A03:2021 | CWE-79 |
| 7 | MEDIUM | Cookie 'session' missing HttpOnly, Secure, SameSite | http://127.0.0.1:8000/ (session) | A05:2021 | CWE-1004 |
| 8 | MEDIUM | Directory listing enabled | http://127.0.0.1:8000/uploads/ | A05:2021 | CWE-548 |
| 9 | MEDIUM | Missing Content-Security-Policy header | http://127.0.0.1:8000/ | A05:2021 | CWE-693 |
| 10 | MEDIUM | Possible insecure direct object reference (IDOR) | http://127.0.0.1:8000/profile (id) | A01:2021 | CWE-639 |
| 11 | MEDIUM | Open redirect | http://127.0.0.1:8000/login (next) | A01:2021 | CWE-601 |
| 12 | MEDIUM | Verbose error message (Python traceback) | http://127.0.0.1:8000/product | A05:2021 | CWE-209 |
| 13 | MEDIUM | Verbose error message (Python traceback) | http://127.0.0.1:8000/profile | A05:2021 | CWE-209 |
| 14 | LOW | Missing or weak X-Frame-Options (clickjacking) | http://127.0.0.1:8000/ | A05:2021 | CWE-1021 |
| 15 | LOW | Missing X-Content-Type-Options: nosniff | http://127.0.0.1:8000/ | A05:2021 | CWE-693 |

## Finding details

### 1. SQL injection (error-based)

- **Severity:** CRITICAL
- **Location:** `http://127.0.0.1:8000/product`, parameter `item`
- **Classification:** [A03:2021 Injection](https://owasp.org/Top10/), [CWE-89](https://cwe.mitre.org/data/definitions/89.html)

**Steps to reproduce**

1. Send GET http://127.0.0.1:8000/product with item=1'
2. Observe the database error in the response

**Request**

```http
GET http://127.0.0.1:8000/product?item=1%27
```

**Evidence**

```
Appending a single quote produced a database error (sqlite3.OperationalError):
HTTP 500
e() ~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ sqlite3.OperationalError: unrecognized token: "'"
```

**Remediation:** Use parameterized queries or prepared statements for every database call, validate input types, and never return database errors to the client.

### 2. SQL injection (boolean-based)

- **Severity:** CRITICAL
- **Location:** `http://127.0.0.1:8000/stock`, parameter `item`
- **Classification:** [A03:2021 Injection](https://owasp.org/Top10/), [CWE-89](https://cwe.mitre.org/data/definitions/89.html)

**Steps to reproduce**

1. Send item=1 AND 1=1 and note the normal response
2. Send item=1 AND 1=2 and note the changed response

**Request**

```http
GET http://127.0.0.1:8000/stock?item=1+AND+1%3D1
```

**Evidence**

```
'1 AND 1=1' returned the original page while '1 AND 1=2' returned a different one:
TRUE  -> HTTP 200
<!DOCTYPE html><html><head><title>Stock</title></head><body><h1>Laptop</h1><p>In stock: 12 units at the Toronto warehouse. Ships within 2 business days.</p></bo
FALSE -> HTTP 200
<!DOCTYPE html><html><head><title>Stock</title></head><body><p>Item unavailable.</p></body></html>
```

**Remediation:** Use parameterized queries or prepared statements and validate input types.

### 3. Exposed .env file (secrets)

- **Severity:** HIGH
- **Location:** `http://127.0.0.1:8000/.env`
- **Classification:** [A01:2021 Broken Access Control](https://owasp.org/Top10/), [CWE-538](https://cwe.mitre.org/data/definitions/538.html)

**Steps to reproduce**

1. Request http://127.0.0.1:8000/.env
2. Observe the file contents are served

**Request**

```http
GET http://127.0.0.1:8000/.env
```

**Evidence**

```
HTTP 200
DB_PASSWORD=Sup3rS3cret API_KEY=demo-not-a-real-key
```

**Remediation:** Remove the file from the web root, block dotfiles and backup extensions at the web server, and rotate any secrets it contained.

### 4. Exposed Git repository metadata

- **Severity:** HIGH
- **Location:** `http://127.0.0.1:8000/.git/HEAD`
- **Classification:** [A01:2021 Broken Access Control](https://owasp.org/Top10/), [CWE-538](https://cwe.mitre.org/data/definitions/538.html)

**Steps to reproduce**

1. Request http://127.0.0.1:8000/.git/HEAD
2. Observe the file contents are served

**Request**

```http
GET http://127.0.0.1:8000/.git/HEAD
```

**Evidence**

```
HTTP 200
ref: refs/heads/main
```

**Remediation:** Remove the file from the web root, block dotfiles and backup extensions at the web server, and rotate any secrets it contained.

### 5. Exposed database backup

- **Severity:** HIGH
- **Location:** `http://127.0.0.1:8000/backup.sql`
- **Classification:** [A01:2021 Broken Access Control](https://owasp.org/Top10/), [CWE-538](https://cwe.mitre.org/data/definitions/538.html)

**Steps to reproduce**

1. Request http://127.0.0.1:8000/backup.sql
2. Observe the file contents are served

**Request**

```http
GET http://127.0.0.1:8000/backup.sql
```

**Evidence**

```
HTTP 200
CREATE TABLE users (id INTEGER, email TEXT, password_hash TEXT);
```

**Remediation:** Remove the file from the web root, block dotfiles and backup extensions at the web server, and rotate any secrets it contained.

### 6. Reflected cross-site scripting (XSS)

- **Severity:** HIGH
- **Location:** `http://127.0.0.1:8000/search`, parameter `q`
- **Classification:** [A03:2021 Injection](https://owasp.org/Top10/), [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

**Steps to reproduce**

1. Send GET http://127.0.0.1:8000/search with q=<script>alert(document.domain)</script>
2. Observe the script tag rendered unencoded in the page

**Request**

```http
GET http://127.0.0.1:8000/search?q=x%3Cvs31b0dd6b%3Ex
```

**Evidence**

```
The marker <vs31b0dd6b> was returned unencoded in an HTML response:
HTTP 200
<!DOCTYPE html><html><head><title>Search</title></head><body><p>Results for: x<vs31b0dd6b>x</p><p>No results.</p></body></html>
```

**Remediation:** HTML-encode user input on output (context-aware escaping) and add a strict Content-Security-Policy as defence in depth.

### 7. Cookie 'session' missing HttpOnly, Secure, SameSite

- **Severity:** MEDIUM
- **Location:** `http://127.0.0.1:8000/`, parameter `session`
- **Classification:** [A05:2021 Security Misconfiguration](https://owasp.org/Top10/), [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html)

**Steps to reproduce**

1. Request http://127.0.0.1:8000/
2. Inspect the Set-Cookie header

**Request**

```http
GET http://127.0.0.1:8000/
```

**Evidence**

```
Set-Cookie: session=3f9a1c; Path=/
```

**Remediation:** Set HttpOnly, Secure and SameSite=Lax or Strict on session cookies.

### 8. Directory listing enabled

- **Severity:** MEDIUM
- **Location:** `http://127.0.0.1:8000/uploads/`
- **Classification:** [A05:2021 Security Misconfiguration](https://owasp.org/Top10/), [CWE-548](https://cwe.mitre.org/data/definitions/548.html)

**Steps to reproduce**

1. Request http://127.0.0.1:8000/uploads/
2. Observe the server lists the folder's files

**Request**

```http
GET http://127.0.0.1:8000/uploads/
```

**Evidence**

```
HTTP 200
<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1><a href='invoice-2026.pdf'>invoice-2026.pdf</a></body></html>
```

**Remediation:** Disable automatic directory indexes on the web server (e.g. Options -Indexes).

### 9. Missing Content-Security-Policy header

- **Severity:** MEDIUM
- **Location:** `http://127.0.0.1:8000/`
- **Classification:** [A05:2021 Security Misconfiguration](https://owasp.org/Top10/), [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

**Steps to reproduce**

1. Request http://127.0.0.1:8000/
2. Inspect the response headers

**Request**

```http
GET http://127.0.0.1:8000/
```

**Evidence**

```
No Content-Security-Policy header in the response
```

**Remediation:** Add a Content-Security-Policy such as default-src 'self'.

### 10. Possible insecure direct object reference (IDOR)

- **Severity:** MEDIUM
- **Location:** `http://127.0.0.1:8000/profile`, parameter `id`
- **Classification:** [A01:2021 Broken Access Control](https://owasp.org/Top10/), [CWE-639](https://cwe.mitre.org/data/definitions/639.html)

**Steps to reproduce**

1. As the current user, request id=1
2. Change it to id=2 and confirm another user's data is returned
3. Verify manually with two accounts: this check is a lead, not proof

**Request**

```http
GET http://127.0.0.1:8000/profile?id=2
```

**Evidence**

```
Changing id from 1 to 2 returned a different record with HTTP 200 and no access error:
HTTP 200
<!DOCTYPE html><html><head><title>Profile</title></head><body><h1>bob</h1><p>Email: bob@example.com</p><p>Payment: Visa ending 1881</p></body></html>
```

**Remediation:** Check on the server that the logged-in user owns or may access the requested object; use indirect or unguessable references.

### 11. Open redirect

- **Severity:** MEDIUM
- **Location:** `http://127.0.0.1:8000/login`, parameter `next`
- **Classification:** [A01:2021 Broken Access Control](https://owasp.org/Top10/), [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

**Steps to reproduce**

1. Send GET http://127.0.0.1:8000/login with next=https://vulnscope-canary.invalid/landing
2. Observe the redirect to the external host (used in phishing)

**Request**

```http
GET http://127.0.0.1:8000/login?next=https%3A%2F%2Fvulnscope-canary.invalid%2Flanding
```

**Evidence**

```
HTTP 302 with Location: https://vulnscope-canary.invalid/landing
```

**Remediation:** Only redirect to relative paths or to an allowlist of trusted hosts; reject absolute and protocol-relative URLs.

### 12. Verbose error message (Python traceback)

- **Severity:** MEDIUM
- **Location:** `http://127.0.0.1:8000/product`
- **Classification:** [A05:2021 Security Misconfiguration](https://owasp.org/Top10/), [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

**Steps to reproduce**

1. Send GET http://127.0.0.1:8000/product?item=1%27
2. Observe internal error details in the response

**Request**

```http
GET http://127.0.0.1:8000/product?item=1%27
```

**Evidence**

```
HTTP 500
Traceback (most recent call last): File "/home/claude/vulnscope/demo/vuln_app.py", line 91, in do_GET route(q) ~~~~~^^^ File "/home/claude/vulnscope/demo/vuln_app.py", line 114, in route_product row = db.
```

**Remediation:** Return a generic error page to clients and log details on the server only; turn off debug mode in production.

### 13. Verbose error message (Python traceback)

- **Severity:** MEDIUM
- **Location:** `http://127.0.0.1:8000/profile`
- **Classification:** [A05:2021 Security Misconfiguration](https://owasp.org/Top10/), [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

**Steps to reproduce**

1. Send GET http://127.0.0.1:8000/profile?id=1%27
2. Observe internal error details in the response

**Request**

```http
GET http://127.0.0.1:8000/profile?id=1%27
```

**Evidence**

```
HTTP 500
Traceback (most recent call last): File "/home/claude/vulnscope/demo/vuln_app.py", line 91, in do_GET route(q) ~~~~~^^^ File "/home/claude/vulnscope/demo/vuln_app.py", line 140, in route_profile uid = int
```

**Remediation:** Return a generic error page to clients and log details on the server only; turn off debug mode in production.

### 14. Missing or weak X-Frame-Options (clickjacking)

- **Severity:** LOW
- **Location:** `http://127.0.0.1:8000/`
- **Classification:** [A05:2021 Security Misconfiguration](https://owasp.org/Top10/), [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html)

**Steps to reproduce**

1. Request http://127.0.0.1:8000/
2. Inspect the response headers

**Request**

```http
GET http://127.0.0.1:8000/
```

**Evidence**

```
X-Frame-Options: not set
```

**Remediation:** Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.

### 15. Missing X-Content-Type-Options: nosniff

- **Severity:** LOW
- **Location:** `http://127.0.0.1:8000/`
- **Classification:** [A05:2021 Security Misconfiguration](https://owasp.org/Top10/), [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

**Steps to reproduce**

1. Request http://127.0.0.1:8000/
2. Inspect the response headers

**Request**

```http
GET http://127.0.0.1:8000/
```

**Evidence**

```
X-Content-Type-Options: not set
```

**Remediation:** Set X-Content-Type-Options: nosniff.
