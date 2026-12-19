"""Security checks. Each check returns ``Finding`` objects with evidence and remediation.

Active checks (XSS, SQLi, open redirect, IDOR) send crafted parameter values to the
endpoints the crawler found. Passive checks (headers, cookies, verbose errors) only
read responses the scanner already received. Discovery checks (sensitive files,
directory listing) request a short list of well-known paths.
"""

from __future__ import annotations

import difflib
import re
import secrets
import urllib.parse
from dataclasses import dataclass, field

from .client import Client, Response
from .crawler import CrawlResult, Endpoint

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

OWASP = {
    "A01": "A01:2021 Broken Access Control",
    "A03": "A03:2021 Injection",
    "A05": "A05:2021 Security Misconfiguration",
}


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    owasp: str
    cwe: str
    url: str
    parameter: str
    evidence: str
    request: str
    remediation: str
    steps: list[str] = field(default_factory=list)

    @property
    def cwe_url(self) -> str:
        return f"https://cwe.mitre.org/data/definitions/{self.cwe.split('-')[1]}.html"


def similarity(a: Response, b: Response) -> float:
    if a.status != b.status:
        return 0.0
    return difflib.SequenceMatcher(None, a.text, b.text).ratio()


def _with(endpoint: Endpoint, name: str, value: str) -> dict:
    params = endpoint.param_dict
    params[name] = value
    return params


# --------------------------------------------------------------------------- injection

def check_xss(client: Client, crawl: CrawlResult) -> list[Finding]:
    findings = []
    for ep in crawl.endpoints:
        for name, _ in ep.params:
            token = secrets.token_hex(4)
            marker = f"<vs{token}>"
            resp = client.send(ep, _with(ep, name, f"x{marker}x"))
            if marker in resp.text and "html" in resp.content_type:
                findings.append(Finding(
                    "xss", "Reflected cross-site scripting (XSS)", "high", OWASP["A03"], "CWE-79",
                    ep.url, name,
                    f"The marker {marker} was returned unencoded in an HTML response:\n"
                    + resp.snippet(marker), resp.request_line(),
                    "HTML-encode user input on output (context-aware escaping) and add a strict "
                    "Content-Security-Policy as defence in depth.",
                    [f"Send {ep.method} {ep.url} with {name}=<script>alert(document.domain)</script>",
                     "Observe the script tag rendered unencoded in the page"],
                ))
    return findings


SQL_ERRORS = [
    re.compile(p, re.I) for p in (
        r"sqlite3?\.OperationalError", r"unrecognized token", r"SQL syntax.*MySQL",
        r"You have an error in your SQL syntax", r"PG::SyntaxError", r"PostgreSQL.*ERROR",
        r"ORA-\d{5}", r"Unclosed quotation mark", r"SQLSTATE\[", r"syntax error at or near",
        r"near \".*\": syntax error",
    )
]


def check_sqli(client: Client, crawl: CrawlResult) -> list[Finding]:
    findings = []
    for ep in crawl.endpoints:
        for name, value in ep.params:
            base = client.send(ep, ep.param_dict)
            # 1. error-based: a single quote should never surface a database error
            resp = client.send(ep, _with(ep, name, f"{value}'"))
            hit = next((rx for rx in SQL_ERRORS if rx.search(resp.text)
                        and not rx.search(base.text)), None)
            if hit:
                match = hit.search(resp.text).group(0)
                findings.append(Finding(
                    "sqli", "SQL injection (error-based)", "critical", OWASP["A03"], "CWE-89",
                    ep.url, name,
                    f"Appending a single quote produced a database error ({match}):\n"
                    + resp.snippet(match), resp.request_line(),
                    "Use parameterized queries or prepared statements for every database call, "
                    "validate input types, and never return database errors to the client.",
                    [f"Send {ep.method} {ep.url} with {name}={value}'",
                     "Observe the database error in the response"],
                ))
                continue
            # 2. boolean-based: a true condition matches the original page, a false one does not
            for true_p, false_p in ((f"{value} AND 1=1", f"{value} AND 1=2"),
                                    (f"{value}' AND '1'='1", f"{value}' AND '1'='2")):
                t = client.send(ep, _with(ep, name, true_p))
                f = client.send(ep, _with(ep, name, false_p))
                if similarity(base, t) > 0.95 and similarity(t, f) < 0.9:
                    findings.append(Finding(
                        "sqli", "SQL injection (boolean-based)", "critical", OWASP["A03"], "CWE-89",
                        ep.url, name,
                        f"'{true_p}' returned the original page while '{false_p}' returned a "
                        f"different one:\nTRUE  -> {t.snippet()}\nFALSE -> {f.snippet()}",
                        t.request_line(),
                        "Use parameterized queries or prepared statements and validate input types.",
                        [f"Send {name}={true_p} and note the normal response",
                         f"Send {name}={false_p} and note the changed response"],
                    ))
                    break
    return findings


REDIRECT_PARAM = re.compile(r"^(next|url|redirect|redirect_uri|redirect_url|return|returnurl|"
                            r"return_to|dest|destination|continue|goto|target)$", re.I)
CANARY = "https://vulnscope-canary.invalid/landing"


def check_open_redirect(client: Client, crawl: CrawlResult) -> list[Finding]:
    findings = []
    for ep in crawl.endpoints:
        for name, _ in ep.params:
            if not REDIRECT_PARAM.match(name):
                continue
            for payload in (CANARY, "//vulnscope-canary.invalid/landing"):
                resp = client.send(ep, _with(ep, name, payload))
                location = resp.headers.get("location", "")
                if 300 <= resp.status < 400 and "vulnscope-canary.invalid" in location:
                    findings.append(Finding(
                        "open_redirect", "Open redirect", "medium", OWASP["A01"], "CWE-601",
                        ep.url, name,
                        f"HTTP {resp.status} with Location: {location}", resp.request_line(),
                        "Only redirect to relative paths or to an allowlist of trusted hosts; "
                        "reject absolute and protocol-relative URLs.",
                        [f"Send {ep.method} {ep.url} with {name}={payload}",
                         "Observe the redirect to the external host (used in phishing)"],
                    ))
                    break
    return findings


IDOR_PARAM = re.compile(r"^(id|uid|user|user_?id|account|account_?id|order|order_?id|"
                        r"doc|doc_?id|invoice|invoice_?id|profile|profile_?id)$", re.I)
DENIED = re.compile(r"not found|forbidden|denied|unauthori[sz]ed|login|sign in", re.I)


def check_idor(client: Client, crawl: CrawlResult) -> list[Finding]:
    findings = []
    for ep in crawl.endpoints:
        for name, value in ep.params:
            if not (IDOR_PARAM.match(name) and value.isdigit()):
                continue
            base = client.send(ep, ep.param_dict)
            other_id = str(int(value) + 1)
            other = client.send(ep, _with(ep, name, other_id))
            if (base.status == other.status == 200 and similarity(base, other) < 0.95
                    and not DENIED.search(other.text)):
                findings.append(Finding(
                    "idor", "Possible insecure direct object reference (IDOR)", "medium",
                    OWASP["A01"], "CWE-639", ep.url, name,
                    f"Changing {name} from {value} to {other_id} returned a different record "
                    f"with HTTP 200 and no access error:\n{other.snippet()}",
                    other.request_line(),
                    "Check on the server that the logged-in user owns or may access the requested "
                    "object; use indirect or unguessable references.",
                    [f"As the current user, request {name}={value}",
                     f"Change it to {name}={other_id} and confirm another user's data is returned",
                     "Verify manually with two accounts: this check is a lead, not proof"],
                ))
    return findings


# --------------------------------------------------------------------------- passive

def check_headers(client: Client, crawl: CrawlResult) -> list[Finding]:
    if not crawl.pages:
        return []
    page = crawl.pages[0]
    h = page.headers
    https = page.url.startswith("https://")
    findings = []

    def add(title, sev, cwe, evidence, fix):
        findings.append(Finding("headers", title, sev, OWASP["A05"], cwe, page.url, "-",
                                evidence, page.request_line(), fix,
                                [f"Request {page.url}", "Inspect the response headers"]))

    csp = h.get("content-security-policy")
    if not csp:
        add("Missing Content-Security-Policy header", "medium", "CWE-693",
            "No Content-Security-Policy header in the response",
            "Add a Content-Security-Policy such as default-src 'self'.")
    elif "unsafe-inline" in csp or re.search(r"(^|\s)\*(\s|;|$)", csp):
        add("Weak Content-Security-Policy", "low", "CWE-693",
            f"Content-Security-Policy: {csp}",
            "Remove 'unsafe-inline' and wildcard sources; use nonces or hashes for scripts.")
    xfo = h.get("x-frame-options", "").upper()
    if xfo not in ("DENY", "SAMEORIGIN") and "frame-ancestors" not in (csp or ""):
        add("Missing or weak X-Frame-Options (clickjacking)", "low", "CWE-1021",
            f"X-Frame-Options: {xfo or 'not set'}",
            "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        add("Missing X-Content-Type-Options: nosniff", "low", "CWE-693",
            f"X-Content-Type-Options: {h.get('x-content-type-options', 'not set')}",
            "Set X-Content-Type-Options: nosniff.")
    if https:  # browsers ignore HSTS sent over plain HTTP (RFC 6797), so only check HTTPS
        hsts = h.get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts)
        if not m or int(m.group(1)) < 15_552_000:
            add("Missing or short Strict-Transport-Security", "medium", "CWE-319",
                f"Strict-Transport-Security: {hsts or 'not set'}",
                "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.")
    return findings


def check_cookies(client: Client, crawl: CrawlResult) -> list[Finding]:
    findings, seen = [], set()
    for resp in client.log:
        for cookie in resp.set_cookies:
            name = cookie.split("=", 1)[0].strip()
            attrs = cookie.lower()
            missing = [flag for flag, present in (
                ("HttpOnly", "httponly" in attrs), ("Secure", "secure" in attrs),
                ("SameSite", "samesite" in attrs)) if not present]
            if not missing or name in seen:
                continue
            seen.add(name)
            sev = "medium" if "HttpOnly" in missing else "low"
            cwe = "CWE-1004" if "HttpOnly" in missing else "CWE-614" if "Secure" in missing else "CWE-1275"
            findings.append(Finding(
                "cookies", f"Cookie '{name}' missing {', '.join(missing)}", sev, OWASP["A05"], cwe,
                resp.url, name, f"Set-Cookie: {cookie}", resp.request_line(),
                "Set HttpOnly, Secure and SameSite=Lax or Strict on session cookies.",
                [f"Request {resp.url}", "Inspect the Set-Cookie header"],
            ))
    return findings


ERROR_SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python traceback"),
    (re.compile(r"at [\w$.]+\([\w]+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"(Fatal error|Warning): .* on line \d+", re.I), "PHP error"),
    (re.compile(r"System\.[\w.]+Exception"), ".NET exception"),
    (re.compile(r"Microsoft OLE DB Provider"), "ASP database error"),
]


def check_verbose_errors(client: Client, crawl: CrawlResult) -> list[Finding]:
    findings, seen = [], set()
    for resp in list(client.log):
        for rx, label in ERROR_SIGNATURES:
            m = rx.search(resp.text)
            path = urllib.parse.urlsplit(resp.url).path
            if m and (path, label) not in seen:
                seen.add((path, label))
                findings.append(Finding(
                    "verbose_error", f"Verbose error message ({label})", "medium", OWASP["A05"],
                    "CWE-209", resp.url.split("?")[0], "-",
                    resp.snippet(m.group(0), 220), resp.request_line(),
                    "Return a generic error page to clients and log details on the server only; "
                    "turn off debug mode in production.",
                    [f"Send {resp.request_line().splitlines()[0]}",
                     "Observe internal error details in the response"],
                ))
    return findings


# --------------------------------------------------------------------------- discovery

SENSITIVE_FILES = [
    ("/.git/HEAD", re.compile(r"^ref: refs/", re.M), "Exposed Git repository metadata", "high"),
    ("/.env", re.compile(r"^[A-Z][A-Z0-9_]+=.+", re.M), "Exposed .env file (secrets)", "high"),
    ("/backup.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I), "Exposed database backup", "high"),
    ("/db.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I), "Exposed database backup", "high"),
    ("/config.php.bak", re.compile(r"<\?php|password", re.I), "Exposed config backup", "high"),
    ("/web.config.bak", re.compile(r"<configuration", re.I), "Exposed config backup", "high"),
    ("/.DS_Store", re.compile("Bud1"), "Exposed .DS_Store file listing", "low"),
]
LISTING_DIRS = ["/backup/", "/backups/", "/uploads/", "/files/", "/static/", "/logs/"]
LISTING = re.compile(r"<title>\s*(Index of|Directory listing for)\s", re.I)


def check_sensitive_files(client: Client, crawl: CrawlResult) -> list[Finding]:
    if not crawl.pages:
        return []
    root = crawl.pages[0].url
    findings = []
    for path, signature, title, sev in SENSITIVE_FILES:
        url = urllib.parse.urljoin(root, path)
        resp = client.request("GET", url)
        m = signature.search(resp.text) if resp.status == 200 else None
        if m:  # the content signature rules out soft-404 pages that return 200
            findings.append(Finding(
                "sensitive_file", title, sev, OWASP["A01"], "CWE-538", url, "-",
                resp.snippet(m.group(0)), resp.request_line(),
                "Remove the file from the web root, block dotfiles and backup extensions at the "
                "web server, and rotate any secrets it contained.",
                [f"Request {url}", "Observe the file contents are served"],
            ))
    return findings


def check_directory_listing(client: Client, crawl: CrawlResult) -> list[Finding]:
    if not crawl.pages:
        return []
    root = crawl.pages[0].url
    candidates = [urllib.parse.urljoin(root, d) for d in LISTING_DIRS]
    findings, seen = [], set()
    responses = [p for p in crawl.pages] + [client.request("GET", u) for u in candidates]
    for resp in responses:
        if resp.status == 200 and LISTING.search(resp.text) and resp.url not in seen:
            seen.add(resp.url)
            findings.append(Finding(
                "dir_listing", "Directory listing enabled", "medium", OWASP["A05"], "CWE-548",
                resp.url, "-", resp.snippet("Index of" if "Index of" in resp.text else None),
                resp.request_line(),
                "Disable automatic directory indexes on the web server (e.g. Options -Indexes).",
                [f"Request {resp.url}", "Observe the server lists the folder's files"],
            ))
    return findings


ACTIVE = [check_sqli, check_xss, check_open_redirect, check_idor]
DISCOVERY = [check_sensitive_files, check_directory_listing]
PASSIVE = [check_headers, check_cookies, check_verbose_errors]  # run last: they read the log

CHECK_NAMES = {
    "sqli": "SQL injection", "xss": "Reflected XSS", "open_redirect": "Open redirect",
    "idor": "IDOR", "sensitive_file": "Sensitive files", "dir_listing": "Directory listing",
    "headers": "Security headers", "cookies": "Cookie flags", "verbose_error": "Verbose errors",
}


def run_all(client: Client, crawl: CrawlResult, only: set[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for check in ACTIVE + DISCOVERY + PASSIVE:
        name = check.__name__.removeprefix("check_")
        name = {"sensitive_files": "sensitive_file", "directory_listing": "dir_listing",
                "verbose_errors": "verbose_error"}.get(name, name)
        if only and name not in only:
            continue
        findings.extend(check(client, crawl))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.check, f.url, f.parameter))
