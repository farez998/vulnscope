"""Same-origin crawler that collects testable endpoints (links with parameters and forms)."""

from __future__ import annotations

import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser

from .client import Client, Response


@dataclass(frozen=True)
class Endpoint:
    method: str
    url: str                       # without query string
    params: tuple[tuple[str, str], ...]
    source: str = ""               # page where it was found

    @property
    def param_dict(self) -> dict[str, str]:
        return dict(self.params)

    def describe(self) -> str:
        names = ", ".join(k for k, _ in self.params)
        return f"{self.method} {self.url} [{names}]"


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(),
                          "inputs": []}
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            if (a.get("type") or "").lower() not in ("submit", "button", "image", "file"):
                self._form["inputs"].append((a["name"], a.get("value") or "test"))

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


@dataclass
class CrawlResult:
    pages: list[Response] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urllib.parse.urlsplit(a), urllib.parse.urlsplit(b)
    return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)


def _strip(url: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    parts = urllib.parse.urlsplit(url)
    params = tuple(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    return urllib.parse.urlunsplit(parts._replace(query="", fragment="")), params


def crawl(client: Client, start: str, max_depth: int = 2, max_pages: int = 50) -> CrawlResult:
    result = CrawlResult()
    seen_pages: set[str] = set()
    seen_endpoints: set[tuple] = set()
    queue = deque([(start, 0)])

    def add_endpoint(method, url, params, source):
        key = (method, url, tuple(sorted(k for k, _ in params)))
        if params and key not in seen_endpoints:
            seen_endpoints.add(key)
            result.endpoints.append(Endpoint(method, url, tuple(params), source))

    while queue and len(result.pages) < max_pages:
        url, depth = queue.popleft()
        if url in seen_pages or not _same_origin(start, url) or not client.in_scope(url):
            continue
        seen_pages.add(url)
        resp = client.request("GET", url)
        result.pages.append(resp)
        base, params = _strip(url)
        add_endpoint("GET", base, params, url)
        if "html" not in resp.content_type:
            continue
        parser = _PageParser()
        parser.feed(resp.text)
        for form in parser.forms:
            action = urllib.parse.urljoin(url, form["action"] or url)
            if _same_origin(start, action):
                add_endpoint(form["method"], _strip(action)[0], form["inputs"], url)
        if depth >= max_depth:
            continue
        for href in parser.links:
            target = urllib.parse.urljoin(url, href).split("#")[0]
            if target.startswith(("http://", "https://")) and _same_origin(start, target):
                queue.append((target, depth + 1))
    return result
