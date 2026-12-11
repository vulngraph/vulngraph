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
