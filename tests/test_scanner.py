"""End-to-end tests: scan the bundled demo app in vulnerable and fixed mode."""

import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "demo"))

import vuln_app  # noqa: E402
from vulnscope import report  # noqa: E402
from vulnscope.cli import scan  # noqa: E402
from vulnscope.client import Client, ScopeError  # noqa: E402


class DemoServer:
    def __init__(self, fixed: bool):
        self.server = vuln_app.serve(0, fixed)  # port 0 = any free port
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class VulnerableModeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = DemoServer(fixed=False)
        cls.rep, cls.findings = scan(cls.app.url, rate=0)

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()

    def find(self, check, path=None, param=None):
        return [f for f in self.findings if f.check == check
                and (path is None or f.url.endswith(path))
                and (param is None or f.parameter == param)]

    def test_crawler_found_links_and_form(self):
        self.assertEqual(self.rep["stats"]["endpoints"], 5)

    def test_sqli_error_based(self):
        f = self.find("sqli", "/product", "item")
        self.assertEqual(len(f), 1)
        self.assertIn("error-based", f[0].title)
        self.assertEqual((f[0].severity, f[0].cwe), ("critical", "CWE-89"))

    def test_sqli_boolean_based_blind(self):
        f = self.find("sqli", "/stock", "item")
        self.assertEqual(len(f), 1)
        self.assertIn("boolean-based", f[0].title)

    def test_reflected_xss(self):
        f = self.find("xss", "/search", "q")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].owasp, "A03:2021 Injection")

    def test_xss_not_reported_for_plain_text_reflection(self):
        # /product echoes the payload inside a text/plain stack trace: not exploitable XSS
        self.assertEqual(self.find("xss", "/product"), [])

    def test_open_redirect(self):
        f = self.find("open_redirect", "/login", "next")
        self.assertEqual(len(f), 1)
        self.assertIn("vulnscope-canary.invalid", f[0].evidence)

    def test_idor_hint(self):
        self.assertEqual(len(self.find("idor", "/profile", "id")), 1)

    def test_sensitive_files(self):
        urls = sorted(f.url.rsplit("/", 1)[-1] or f.url for f in self.find("sensitive_file"))
        self.assertEqual(urls, [".env", "HEAD", "backup.sql"])

    def test_directory_listing(self):
        self.assertEqual(len(self.find("dir_listing", "/uploads/")), 1)

    def test_verbose_errors(self):
        paths = sorted(f.url.rsplit("/", 1)[-1] for f in self.find("verbose_error"))
        self.assertEqual(paths, ["product", "profile"])

    def test_security_headers(self):
        titles = " ".join(f.title for f in self.find("headers"))
        self.assertIn("Content-Security-Policy", titles)
        self.assertIn("X-Frame-Options", titles)
        self.assertIn("X-Content-Type-Options", titles)
        self.assertNotIn("Strict-Transport-Security", titles)  # HSTS only applies over HTTPS

    def test_cookie_flags(self):
        f = self.find("cookies", param="session")
        self.assertEqual(len(f), 1)
        for flag in ("HttpOnly", "Secure", "SameSite"):
            self.assertIn(flag, f[0].title)

    def test_findings_sorted_by_severity(self):
        order = ["critical", "high", "medium", "low"]
        ranks = [order.index(f.severity) for f in self.findings]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(self.rep["risk"], "CRITICAL")

    def test_every_finding_is_documented(self):
        for f in self.findings:
            self.assertTrue(f.evidence and f.remediation and f.steps and f.request, f.title)
            self.assertRegex(f.owasp, r"^A\d\d:2021 ")
            self.assertRegex(f.cwe, r"^CWE-\d+$")

    def test_reports_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = report.write_all(self.rep, tmp)
            self.assertEqual(sorted(p.name for p in paths),
                             ["findings.csv", "report.html", "report.json", "report.md"])
            md = Path(tmp, "report.md").read_text()
            self.assertIn("## Executive summary", md)
            self.assertIn("Steps to reproduce", md)


class FixedModeTests(unittest.TestCase):
    def test_no_false_positives_on_fixed_app(self):
        app = DemoServer(fixed=True)
        try:
            rep, findings = scan(app.url, rate=0)
        finally:
            app.stop()
        self.assertEqual([f.title for f in findings], [])
        self.assertEqual(rep["risk"], "NONE")


class ScopeTests(unittest.TestCase):
    def test_out_of_scope_target_refused(self):
        with self.assertRaises(ScopeError):
            scan("http://example.com/", rate=0)

    def test_client_refuses_out_of_scope_request(self):
        client = Client(scope={"127.0.0.1"})
        with self.assertRaises(ScopeError):
            client.request("GET", "http://10.0.0.5/")
        self.assertEqual(client.log, [])  # nothing was sent

    def test_cli_exit_code_for_out_of_scope(self):
        result = subprocess.run([sys.executable, "-m", "vulnscope", "scan", "http://example.com/",
                                 "-q", "--out", tempfile.gettempdir() + "/vs-scope"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("not in scope", result.stderr)

    def test_redirects_are_not_followed_off_scope(self):
        app = DemoServer(fixed=False)
        try:
            client = Client(scope={"127.0.0.1"}, rate=0)
            resp = client.request("GET", app.url + "login?next=https://evil.example/")
            self.assertEqual(resp.status, 302)
            self.assertEqual(len(client.log), 1)
        finally:
            app.stop()


class CliTests(unittest.TestCase):
    def test_cli_scan_with_fail_on(self):
        app = DemoServer(fixed=False)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(
                    [sys.executable, "-m", "vulnscope", "scan", app.url, "--rate", "0", "-q",
                     "--out", tmp, "--fail-on", "high"], cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(Path(tmp, "report.html").exists())
        finally:
            app.stop()


if __name__ == "__main__":
    unittest.main()
