import json
import re
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from pqcutover.__main__ import main
from pqcutover.portfolio import (
    REPO_URL,
    PortfolioError,
    load_portfolio_bundle,
    render_portfolio_html,
)

ROOT = Path(__file__).resolve().parents[2]
REPORT_FILES = (
    "run.json",
    "interop.json",
    "middlebox.json",
    "chains.json",
    "proxy.json",
    "evidence-chain.json",
)
EVIDENCE_DIRS = (
    "evidence",
    "interop-evidence",
    "middlebox-evidence",
    "chain-evidence",
    "proxy-evidence",
)


def copy_bundle(destination: Path) -> None:
    reports = destination / "reports"
    reports.mkdir(parents=True)
    for name in REPORT_FILES:
        shutil.copy2(ROOT / "reports" / name, reports / name)
    for name in EVIDENCE_DIRS:
        shutil.copytree(ROOT / "reports" / name, reports / name)


class PortfolioPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_portfolio_bundle(ROOT)
        cls.page = (ROOT / "reports" / "index.html").read_text(encoding="utf-8")

    def test_committed_page_matches_generator(self):
        self.assertEqual(render_portfolio_html(self.bundle), self.page)

    def test_page_summarizes_all_five_sets_proxy_and_gate(self):
        page = self.page
        for text in (
            "Post-Quantum TLS Lab",
            "Two-hop matrix",
            "Cross-library interop",
            "Middlebox and record size",
            "Multi-hop chains",
            "nginx proxy path",
            "73 of 73 measured cases matched their fixtures",
            "16 of 16 hybrid pairs verified (X25519MLKEM768)",
            "1,381 to 1,431 bytes",
            "1,200-byte limit blocks hybrid on 4 of 4 stacks; classical passes on 4 of 4",
            "proxy-hybrid-hybrid",
            "proxy-hybrid-classical",
            "proxy-classical-hybrid",
            "proxy-classical-classical",
            "proxy-hybrid-unobserved",
            "not observed",
            "VERIFIED_HYBRID",
            "NOT_READY",
            "UNKNOWN",
            "Gate check",
            "PASS",
            "18 entries",
            "30 December 2026 at 22:20 UTC",
            "8f0873258109dbaabcd539539fb1d76f0b81b396cc17c8a896bc4d086d44615d",
            'href="run.html"',
            f'href="{REPO_URL}"',
        ):
            self.assertIn(text, page)

    def test_page_has_no_scripts_or_external_assets(self):
        lower = self.page.lower()
        for forbidden in (
            "<script",
            "<link",
            "<img",
            "<iframe",
            "@import",
            "@font-face",
            "url(",
            " src=",
        ):
            self.assertNotIn(forbidden, lower)
        urls = re.findall(r"https?://[^\s\"'<>]+", self.page)
        self.assertTrue(urls)
        self.assertTrue(all(url.startswith(REPO_URL) for url in urls), urls)
        self.assertNotIn("http://", lower)

    def test_render_escapes_untrusted_values(self):
        bundle = json.loads(json.dumps(self.bundle))
        bundle["layers"][0]["title"] = '<script>alert("x")</script>'
        bundle["proxy_rows"][0]["scenario"] = '"><img src=x onerror=1>'
        bundle["proxy_rows"][0]["hop_a"]["group"] = "<svg onload=1>"
        bundle["findings"][0]["body"] = "<b>bad</b>"
        page = render_portfolio_html(bundle)
        self.assertNotIn('<script>alert("x")</script>', page)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("<svg", page)
        self.assertNotIn("<b>bad</b>", page)
        self.assertIn("&lt;b&gt;bad&lt;/b&gt;", page)

    def test_missing_bundle_data_rejected(self):
        with self.assertRaises(PortfolioError):
            render_portfolio_html({})

    def test_tampered_report_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_bundle(root)
            run_path = root / "reports" / "run.json"
            doc = json.loads(run_path.read_text(encoding="utf-8"))
            doc["cases"][0]["reasons"] = ["tampered"]
            run_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(PortfolioError) as ctx:
                load_portfolio_bundle(root)
            self.assertIn("gate check failed", str(ctx.exception))

    def test_cli_portfolio_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "index.html"
            out = StringIO()
            with redirect_stdout(out):
                rc = main(
                    [
                        "portfolio",
                        "--root",
                        str(ROOT),
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(rc, 0, out.getvalue())
            self.assertTrue(output.exists())
            self.assertEqual(output.read_text(encoding="utf-8"), self.page)
            self.assertIn("gate PASS", out.getvalue())

    def test_cli_portfolio_bad_input_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            err = StringIO()
            with redirect_stdout(StringIO()), redirect_stderr(err):
                rc = main(
                    [
                        "portfolio",
                        "--root",
                        tmp,
                        "--output",
                        str(Path(tmp) / "index.html"),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("portfolio failed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
