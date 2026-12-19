"""HTTP client with scope enforcement, rate limiting and a full request log.

Every request goes through ``Client.request``, which:
  * refuses any host that is not in the scope allowlist,
  * never follows redirects (an open redirect must not take the scanner off scope),
  * waits between requests so the target is not flooded,
  * keeps every response so passive checks (verbose errors) can review them.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = "VulnScope/0.1 (authorized security testing)"
MAX_BODY = 1_000_000


class ScopeError(Exception):
    """Raised when a request would leave the authorized scope."""


@dataclass
class Response:
    method: str
    url: str
    status: int
    headers: dict[str, str]
    set_cookies: list[str]
    raw: bytes
    elapsed: float
    sent_body: str | None = None

    @property
    def text(self) -> str:
        return self.raw.decode("utf-8", errors="replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").lower()

    def request_line(self) -> str:
        line = f"{self.method} {self.url}"
        if self.sent_body:
            line += f"\n\n{self.sent_body}"
        return line

    def snippet(self, needle: str | None = None, width: int = 160) -> str:
        """Short response excerpt, centred on ``needle`` when given."""
        text = self.text
        if needle and needle in text:
            i = text.index(needle)
            start = max(0, i - width // 2)
            text = text[start:start + width]
        else:
            text = text[:width]
        return f"HTTP {self.status}\n" + " ".join(text.split())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


def normalise_scope(hosts: list[str] | None) -> set[str]:
    hosts = hosts or ["localhost", "127.0.0.1"]
    return {h.strip().lower() for h in hosts if h.strip()}


@dataclass
class Client:
    scope: set[str]
    rate: float = 10.0          # max requests per second
    timeout: float = 10.0
    proxy: str | None = None    # e.g. http://127.0.0.1:8080 to send traffic through Burp
    log: list[Response] = field(default_factory=list)
    _last: float = 0.0

    def __post_init__(self):
        proxies = {"http": self.proxy, "https": self.proxy} if self.proxy else {}
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(proxies), _NoRedirect())

    def in_scope(self, url: str) -> bool:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        return host in self.scope

    def _throttle(self):
        if self.rate <= 0:
            return
        wait = self._last + 1.0 / self.rate - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    def request(self, method: str, url: str, data: dict | None = None) -> Response:
        if not self.in_scope(url):
            raise ScopeError(f"Refusing out-of-scope request to {url}")
        method = method.upper()
        body = urllib.parse.urlencode(data).encode() if data is not None and method == "POST" else None
        if data is not None and method == "GET":
            parts = urllib.parse.urlsplit(url)
            url = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(data)))
        req = urllib.request.Request(url, data=body, method=method,
                                     headers={"User-Agent": USER_AGENT})
        if body is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        self._throttle()
        start = time.monotonic()
        try:
            resp = self._opener.open(req, timeout=self.timeout)
            status, headers, raw = resp.status, resp.headers, resp.read(MAX_BODY)
        except urllib.error.HTTPError as err:
            status, headers, raw = err.code, err.headers, err.read(MAX_BODY)
        result = Response(
            method=method, url=url, status=status,
            headers={k.lower(): v for k, v in headers.items()},
            set_cookies=headers.get_all("Set-Cookie") or [],
            raw=raw, elapsed=time.monotonic() - start,
            sent_body=body.decode() if body else None,
        )
        self.log.append(result)
        return result

    def send(self, endpoint, params: dict) -> Response:
        return self.request(endpoint.method, endpoint.url, params)
