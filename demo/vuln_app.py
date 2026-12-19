"""Deliberately vulnerable demo web app for testing VulnScope. Binds to 127.0.0.1 only.

    python demo/vuln_app.py               # vulnerable mode on http://127.0.0.1:8000
    python demo/vuln_app.py --fixed       # same app with every issue fixed

Vulnerable mode contains one example of each issue VulnScope checks for: SQL injection
(error-based and blind),
reflected XSS, open redirect, IDOR, exposed .git/.env/backup files, directory listing,
verbose errors, missing security headers and insecure cookie flags. Do not expose it.
"""

from __future__ import annotations

import argparse
import html
import sqlite3
import threading
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PRODUCTS = [(1, "Laptop", 999), (2, "Monitor", 249), (3, "Keyboard", 79)]
USERS = {1: ("alice", "alice@example.com", "Visa ending 4242"),
         2: ("bob", "bob@example.com", "Visa ending 1881")}
CURRENT_USER = 1  # the "logged in" user for the IDOR example

INDEX = """<!DOCTYPE html><html><head><title>Acme Store</title></head><body>
<h1>Acme Store</h1>
<ul>
<li><a href="/search?q=laptop">Search</a></li>
<li><a href="/product?item=1">Laptop</a></li>
<li><a href="/stock?item=1">Stock check</a></li>
<li><a href="/profile?id=1">My profile</a></li>
<li><a href="/login?next=/account">Login</a></li>
<li><a href="https://example.org/">External link (not crawled)</a></li>
</ul>
<form action="/search" method="get"><input name="q" value=""><input type="submit" value="Go"></form>
</body></html>"""


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE products (id INTEGER, name TEXT, price INTEGER)")
    db.executemany("INSERT INTO products VALUES (?, ?, ?)", PRODUCTS)
    return db


def make_handler(fixed: bool):
    db = make_db()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = "AcmeHTTP/1.0"

        def log_message(self, *args):  # keep test output quiet
            pass

        # ---------------------------------------------------------------- helpers
        def send(self, status=200, body="", ctype="text/html; charset=utf-8", extra=None):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            if fixed:
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def page(self, title, content):
            return f"<!DOCTYPE html><html><head><title>{title}</title></head><body>{content}</body></html>"

        def error(self, exc: Exception):
            if fixed:
                self.send(500, self.page("Error", "<p>Something went wrong.</p>"))
            else:  # debug mode: leaks the stack trace and SQL
                self.send(500, traceback.format_exc(), "text/plain; charset=utf-8")

        # ---------------------------------------------------------------- routes
        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
            route = getattr(self, "route_" + {
                "/": "index", "/search": "search", "/product": "product", "/stock": "stock", "/profile": "profile",
                "/login": "login", "/.git/HEAD": "git", "/.env": "env", "/backup.sql": "backup",
                "/uploads/": "uploads"}.get(url.path, "not_found"))
            try:
                route(q)
            except Exception as exc:  # noqa: BLE001
                self.error(exc)

        def route_index(self, q):
            cookie = ("session=3f9a1c; Path=/; HttpOnly; Secure; SameSite=Strict" if fixed
                      else "session=3f9a1c; Path=/")
            self.send(200, INDEX, extra={"Set-Cookie": cookie})

        def route_search(self, q):
            term = q.get("q", "")
            shown = html.escape(term) if fixed else term          # XSS when not escaped
            self.send(200, self.page("Search", f"<p>Results for: {shown}</p><p>No results.</p>"))

        def route_product(self, q):
            item = q.get("item", "1")
            with lock:
                if fixed:
                    if not item.isdigit():
                        return self.send(400, self.page("Bad request", "<p>Invalid item.</p>"))
                    row = db.execute("SELECT name, price FROM products WHERE id = ?",
                                     (int(item),)).fetchone()
                else:  # string concatenation: SQL injection
                    row = db.execute(f"SELECT name, price FROM products WHERE id = {item}").fetchone()
            if not row:
                return self.send(404, self.page("Product", "<p>No product found.</p>"))
            body = (f"<h1>{row[0]}</h1><p>Price: ${row[1]}</p>"
                    "<p>" + "Free shipping on all orders. " * 8 + "</p>")
            self.send(200, self.page("Product", body))

        def route_stock(self, q):
            """Blind SQL injection: errors are hidden, but the query is still concatenated."""
            item = q.get("item", "1")
            try:
                with lock:
                    if fixed:
                        if not item.isdigit():
                            return self.send(400, self.page("Bad request", "<p>Invalid item.</p>"))
                        row = db.execute("SELECT name FROM products WHERE id = ?", (int(item),)).fetchone()
                    else:
                        row = db.execute(f"SELECT name FROM products WHERE id = {item}").fetchone()
            except sqlite3.Error:
                return self.send(500, self.page("Error", "<p>Something went wrong.</p>"))
            if not row:
                return self.send(200, self.page("Stock", "<p>Item unavailable.</p>"))
            self.send(200, self.page("Stock", f"<h1>{row[0]}</h1><p>In stock: 12 units at the "
                                              "Toronto warehouse. Ships within 2 business days.</p>"))

        def route_profile(self, q):
            uid = int(q.get("id", "1"))     # ValueError on bad input -> verbose error
            if fixed and uid != CURRENT_USER:
                return self.send(403, self.page("Forbidden", "<p>Access denied.</p>"))
            user = USERS.get(uid)
            if not user:
                return self.send(404, self.page("Profile", "<p>User not found.</p>"))
            self.send(200, self.page("Profile", f"<h1>{user[0]}</h1><p>Email: {user[1]}</p>"
                                                f"<p>Payment: {user[2]}</p>"))

        def route_login(self, q):
            nxt = q.get("next", "/")
            if fixed and (not nxt.startswith("/") or nxt.startswith("//")):
                nxt = "/"
            self.send(302, "", extra={"Location": nxt})

        def route_git(self, q):
            if fixed:
                return self.route_not_found(q)
            self.send(200, "ref: refs/heads/main\n", "text/plain")

        def route_env(self, q):
            if fixed:
                return self.route_not_found(q)
            self.send(200, "DB_PASSWORD=Sup3rS3cret\nAPI_KEY=demo-not-a-real-key\n", "text/plain")

        def route_backup(self, q):
            if fixed:
                return self.route_not_found(q)
            self.send(200, "CREATE TABLE users (id INTEGER, email TEXT, password_hash TEXT);\n",
                      "text/plain")

        def route_uploads(self, q):
            if fixed:
                return self.route_not_found(q)
            self.send(200, "<html><head><title>Index of /uploads/</title></head><body>"
                           "<h1>Index of /uploads/</h1><a href='invoice-2026.pdf'>invoice-2026.pdf</a>"
                           "</body></html>")

        def route_not_found(self, q):
            self.send(404, self.page("Not found", "<p>Page not found.</p>"))

    return Handler


def serve(port: int = 8000, fixed: bool = False) -> ThreadingHTTPServer:
    """Create the server (127.0.0.1 only). Caller runs serve_forever()."""
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(fixed))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--fixed", action="store_true", help="run the secure version")
    a = ap.parse_args()
    srv = serve(a.port, a.fixed)
    print(f"Demo app ({'fixed' if a.fixed else 'VULNERABLE'}) on http://127.0.0.1:{a.port}/  Ctrl+C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
