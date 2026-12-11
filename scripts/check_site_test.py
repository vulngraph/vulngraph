import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("check_site", Path(__file__).with_name("check-site.py"))
check_site = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_site)

HEAD = '<html lang="en"><head><meta name="viewport" content="x"><meta name="description" content="x"><title>x</title></head><body><h1>x</h1>'


class CheckSiteTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "demo.js").write_text("")

    def page(self, body):
        return check_site.check(HEAD + body + "</body></html>", self.root)

    def test_published_page_passes(self):
        check_site.check((check_site.ROOT / "index.html").read_text())

    def test_relative_same_origin_script_is_allowed(self):
        self.assertEqual(["demo.js"], self.page('<script src="demo.js" defer></script>').scripts)

    def test_inline_and_external_scripts_are_rejected(self):
        for body in (
            "<script>alert(1)</script>",
            '<script src="demo.js">alert(1)</script>',
            "<script></script>",
            '<script src="https://cdn.example.com/x.js"></script>',
            '<script src="//cdn.example.com/x.js"></script>',
            '<script src="/demo.js"></script>',
            '<script src="data:text/javascript,alert(1)"></script>',
            '<script src="missing.js"></script>',
            '<script src="../outside.js"></script>',
            '<script src="demo-graph.json"></script>',
            '<script src="demo-graph.json?.js"></script>',
            '<script src="demo-graph.json#.js"></script>',
            '<script src="demo .js"></script>',
            '<script src="demo\\.js"></script>',
            '<script src="demo.js" type="text/plain"></script>',
            '<base href="https://evil.example/"><script src="demo.js"></script>',
            '<svg><script src="demo.js" href="https://evil.example/x.js"></script></svg>',
            '<svg><script src="demo.js" xlink:href="https://evil.example/x.js"></script></svg>',
            '<svg><script xlink:href="https://evil.example/x.js"/></svg>',
        ):
            with self.subTest(body=body), self.assertRaises(AssertionError):
                self.page(body)

    def test_module_and_self_closing_scripts_are_read(self):
        self.assertEqual(["demo.js"], self.page('<script type="module" src="demo.js"></script>').scripts)
        self.assertEqual(["demo.js"], self.page('<svg><script src="demo.js"/></svg><p>text after</p>').scripts)

    def test_only_links_canonical_and_the_badge_are_external(self):
        self.page('<a href="https://example.com/">x</a><link rel="canonical" href="https://vulngraph.ai/">')
        self.page(f'<img src="{check_site.STAR_BADGE}" alt="" width="1" height="1">')
        for body in (
            '<link rel="stylesheet" href="https://evil.example/x.css">',
            '<link rel="preload" href="https://evil.example/x.js">',
            '<svg><use href="https://evil.example/x.svg#a"/></svg>',
            '<svg><image xlink:href="https://evil.example/x.png"/></svg>',
            '<img src="https://evil.example/x.png" alt="" width="1" height="1">',
            '<a href="http://example.com/">x</a>',
        ):
            with self.subTest(body=body), self.assertRaises(AssertionError):
                self.page(body)

    def test_obfuscated_script_urls_and_refresh_are_rejected(self):
        for body in (
            '<a href=" JavaScript:alert(1)">x</a>',
            '<a href="java&#9;script:alert(1)">x</a>',
            '<a href="java&#10;script:alert(1)">x</a>',
            '<a href="java&Tab;script:alert(1)">x</a>',
            '<a href="&#1;javascript:alert(1)">x</a>',
            '<svg><a xlink:href="javascript:alert(1)">x</a></svg>',
            '<a href="vbscript:x">x</a>',
            '<meta http-equiv="Refresh" content="0; url=https://evil.example/">',
        ):
            with self.subTest(body=body), self.assertRaises(AssertionError):
                self.page(body)

    def test_handlers_frames_and_forms_stay_banned(self):
        for body in (
            '<button onclick="x()">x</button>',
            '<a href="javascript:alert(1)">x</a>',
            '<iframe src="demo.js"></iframe>',
            "<form></form>",
            '<object data="demo.js"></object>',
        ):
            with self.subTest(body=body), self.assertRaises(AssertionError):
                self.page(body)

    def test_email_outside_email_off_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.page("<p>you@example.com</p>")
        self.page("<p><!--email_off-->you@example.com<!--/email_off--></p>")


if __name__ == "__main__":
    unittest.main()
