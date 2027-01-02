import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("check_site", Path(__file__).with_name("check-site.py"))
check_site = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_site)

HEAD = '<html lang="en"><head>' + f'<meta http-equiv="Content-Security-Policy" content="{check_site.CSP}">' + '<meta name="viewport" content="x"><meta name="description" content="x"><title>x</title></head><body><h1>x</h1>'


class CheckSiteTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "demo.js").write_text("")

    def page(self, body):
        return check_site.check(HEAD + body + "</body></html>", self.root)

    def test_published_pages_pass(self):
        names = [path.name for path in check_site.pages()]
        self.assertIn("index.html", names)
        for path in check_site.pages():
            with self.subTest(page=path.name):
                check_site.check(path.read_text())

    def test_anchor_on_another_page_must_exist(self):
        (self.root / "other.html").write_text('<p id="there">x</p>')
        self.page('<a href="other.html#there">x</a>')
        self.rejects('<a href="other.html#missing">x</a>')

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

    def rejects(self, *bodies):
        for body in bodies:
            with self.subTest(body=body), self.assertRaises(AssertionError):
                self.page(body)

    def test_only_src_and_defer_on_a_top_level_script(self):
        self.rejects(
            '<script type="module" src="demo.js"></script>',
            '<script src="demo.js" async></script>',
            '<script src="demo.js" type=""></script>',
            '<script src="demo.js" defer="javascript:alert(1)"></script>',
            '<svg><script src="demo.js"/></svg>',
            '<svg><script src="demo.js"/>alert(1)</svg>',
            '<script src="./demo.js"></script>',
            '<script src="a/../demo.js"></script>',
            '<script src="DEMO.JS"></script>',
            '<script src=".js"></script>',
        )

    def test_duplicate_attributes_are_rejected(self):
        # Browsers use the first of two same-named attributes; a dict keeps the last.
        self.rejects(
            '<script src="https://evil.example/x.js" src="demo.js"></script>',
            '<script src="//evil.example/x.js" src="demo.js"></script>',
            '<a href="javascript:alert(1)" href="#">x</a>',
            '<script type="text/plain" type="module" src="demo.js"></script>',
            '<meta http-equiv="refresh" http-equiv="x" content="0;url=https://evil.example/">',
            '<link rel="stylesheet" rel="canonical" href="https://evil.example/x.css">',
            '<img src="https://evil.example/x.png" src="a" alt="" width="1" height="1">',
        )

    def test_script_markup_hidden_from_the_parser_is_rejected(self):
        self.rejects(
            "<!--<script>alert(1)</script>-->",
            "<![CDATA[<script>alert(1)</script>]]>",
            "<title><script>alert(1)</script></title>",
            "<textarea><script>alert(1)</script></textarea>",
            "<scr<script>ipt>alert(1)</script>",
            '<script src="demo.js"></script ><script>alert(1)</script>',
        )

    def test_styles_and_other_url_attributes_cannot_load_external_content(self):
        self.rejects(
            "<style>@import url(https://evil.example/x.css);</style>",
            "<svg><style>@import url(https://evil.example/x.css);</style></svg>",
            '<p style="background:url(https://evil.example/x.png)">x</p>',
            '<p style="background:url(javascript:alert(1))">x</p>',
            '<img src="demo.js" srcset="demo.js 1x, https://evil.example/x.png 2x" alt="" width="1" height="1">',
            '<picture><source srcset="https://evil.example/x.png"></picture>',
            '<link rel="preload" as="image" imagesrcset="https://evil.example/x.png 1x">',
            '<link rel="canonical" href="https://vulngraph.ai/" imagesrcset="https://evil.example/x.png 1x">',
            '<link rel="CANONICAL" href="https://evil.example/">',
            '<video poster="https://evil.example/x.png"></video>',
            '<div background="https://evil.example/x.png">x</div>',
            '<a href="#" ping="https://evil.example/">x</a>',
            '<button formaction="https://evil.example/">x</button>',
            '<svg><a href="https://evil.example/">x</a></svg>',
            '<img src="//evil.example/x.png" alt="" width="1" height="1">',
            '<img src="\\\\evil.example/x.png" alt="" width="1" height="1">',
            '<img src="/\\evil.example/x.png" alt="" width="1" height="1">',
            '<a href="data:text/html,x">x</a>',
            '<meta http-equiv="Content-Security-Policy" content="script-src *">',
        )

    def test_the_content_security_policy_is_required_exactly(self):
        policy = f'<meta http-equiv="Content-Security-Policy" content="{check_site.CSP}">'
        bare = HEAD.replace(policy, "")
        for html in (
            bare,
            bare.replace("<head>", '<head><meta http-equiv="Content-Security-Policy" content="script-src *">'),
            bare.replace("<head>", "<head>" + policy.replace("'none'", "'self'", 1)),
            bare.replace("<head>", "<head>" + policy.replace("Content-Security-Policy", "content-security-policy")),
            bare.replace("<head>", '<head><meta charset="utf-8">' + policy),
            HEAD + policy,
        ):
            with self.subTest(html=html[:120]), self.assertRaises(AssertionError):
                check_site.check(html + "</body></html>", self.root)
        self.rejects(
            '<meta http-equiv="refresh" content="0; url=https://evil.example/">',
            '<meta http-equiv="set-cookie" content="a=b">',
        )

    def test_parser_differentials_are_rejected(self):
        self.page('<svg><title id="t">A plain SVG title</title></svg>')
        self.rejects(
            # A browser ends this at the first ">", which this parser does not.
            '<![CDATA[ > <img src="https://evil.example/x.png" alt="" width="1" height="1"> ]]>',
            '<![if !IE]>x<![endif]>',
            # An SVG <title> is an HTML integration point; this parser reads text.
            '<svg><title><img src=https://evil.example/x.png><a href=javascript:alert(1)>y</a></title></svg>',
            '<svg><title><script src="//evil.example/x.js"></script></title></svg>',
            '<svg><rect fill="url(https://evil.example/x.svg#a)"/></svg>',
            '<svg><rect filter="url( //evil.example/x.svg#a)"/></svg>',
            '<svg><rect mask="url(\'data:image/svg+xml,x\')"/></svg>',
        )
        self.page('<svg><rect fill="url(#grid)"/></svg>')

    def test_svg_animation_is_banned(self):
        self.rejects(
            '<svg><a><animate attributeName="href" values="#;javascript:alert(1)"/></a></svg>',
            '<svg><a><set attributeName="href" to=" javascript:alert(1)"/></a></svg>',
            '<svg><animateMotion dur="1s"/></svg>',
        )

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

    def test_website_llms_txt_matches_root(self):
        repo = check_site.ROOT.parent
        self.assertEqual((repo / "llms.txt").read_text(), (check_site.ROOT / "llms.txt").read_text())


if __name__ == "__main__":
    unittest.main()
