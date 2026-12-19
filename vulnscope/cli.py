"""Command-line entry point.

    python -m vulnscope scan http://127.0.0.1:8000 --out reports/demo
    python -m vulnscope scan https://staging.example.com --scope staging.example.com --rate 5
"""

from __future__ import annotations

import argparse
import sys
import urllib.parse

from . import checks, crawler, report
from .client import Client, ScopeError, normalise_scope

BANNER = """\
VulnScope - web application security scanner
AUTHORIZED TESTING ONLY: scan only systems you own or have written permission to test.
Unauthorized scanning may be illegal (e.g. Criminal Code of Canada s.342.1, US CFAA)."""


def scan(target: str, scope: list[str] | None = None, rate: float = 10.0, depth: int = 2,
         max_pages: int = 50, proxy: str | None = None, only: set[str] | None = None):
    """Crawl and test ``target``. Returns (report dict, findings). Raises ScopeError."""
    client = Client(scope=normalise_scope(scope), rate=rate, proxy=proxy)
    if not client.in_scope(target):
        raise ScopeError(f"{urllib.parse.urlsplit(target).hostname} is not in scope "
                         f"{sorted(client.scope)}. Add it with --scope only if you are authorized.")
    crawl = crawler.crawl(client, target, max_depth=depth, max_pages=max_pages)
    findings = checks.run_all(client, crawl, only)
    stats = {"requests": len(client.log), "pages": len(crawl.pages), "endpoints": len(crawl.endpoints)}
    return report.build(target, sorted(client.scope), findings, stats), findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vulnscope", description="OWASP Top 10 web scanner "
                                     "for authorized testing")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="crawl and test a web application")
    s.add_argument("target", help="start URL, e.g. http://127.0.0.1:8000/")
    s.add_argument("--scope", nargs="+", help="hosts you are authorized to test "
                   "(default: localhost 127.0.0.1)")
    s.add_argument("--rate", type=float, default=10.0, help="max requests per second (default 10)")
    s.add_argument("--depth", type=int, default=2, help="crawl depth (default 2)")
    s.add_argument("--max-pages", type=int, default=50)
    s.add_argument("--proxy", help="send traffic through a proxy such as Burp: http://127.0.0.1:8080")
    s.add_argument("--checks", nargs="+", choices=sorted(checks.CHECK_NAMES),
                   help="run only these checks")
    s.add_argument("--out", default="vulnscope-report", help="report folder")
    s.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                   help="exit 1 if a finding of this severity or worse exists (for CI pipelines)")
    s.add_argument("-q", "--quiet", action="store_true", help="hide the banner")
    args = parser.parse_args(argv)

    if not args.quiet:
        print(BANNER + "\n")
    try:
        rep, findings = scan(args.target, args.scope, args.rate, args.depth, args.max_pages,
                             args.proxy, set(args.checks) if args.checks else None)
    except ScopeError as err:
        print(f"Out of scope: {err}", file=sys.stderr)
        return 2
    paths = report.write_all(rep, args.out)
    st = rep["stats"]
    print(f"Risk {rep['risk']}: {len(findings)} findings from {st['requests']} requests "
          f"({st['pages']} pages, {st['endpoints']} endpoints)")
    for f in findings:
        loc = f.url + (f" [{f.parameter}]" if f.parameter != "-" else "")
        print(f"  [{f.severity.upper():8}] {f.title:<48} {loc}")
    print("Reports: " + ", ".join(str(p) for p in paths))
    if args.fail_on:
        order = ["low", "medium", "high", "critical"]
        if any(order.index(f.severity) >= order.index(args.fail_on) for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
