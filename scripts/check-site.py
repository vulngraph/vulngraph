"""Validate the static artifact without network access or build dependencies."""

from html.parser import HTMLParser
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1] / "website"
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# The one script form allowed: <script src="name.js" defer>, a lowercase
# relative path of plain segments (no dot segments, query, fragment, scheme,
# escape or space) to a file under website/.
SCRIPT_SRC = re.compile(r"[a-z0-9][a-z0-9_-]*(?:/[a-z0-9][a-z0-9_-]*)*\.js")
SCRIPT_ATTRS = {"src", "defer"}
# Elements that run, embed or restyle content, or hide markup from this
# parser (raw-text elements), none of which the page uses.
BANNED_TAGS = {
    "iframe", "frame", "frameset", "portal", "form", "object", "embed", "applet", "base", "style",
    "textarea", "xmp", "plaintext", "noscript", "template", "animate", "set", "animatemotion", "animatetransform",
}
# Attributes the browser fetches or navigates to. srcset-like values list
# several URLs, separated by commas, each followed by a descriptor.
URL_ATTRS = ("href", "src", "xlink:href", "poster", "background", "ping", "formaction", "action", "data",
             "manifest", "cite", "longdesc", "code", "codebase")
SRCSET_ATTRS = ("srcset", "imagesrcset")
# Browsers drop ASCII whitespace and control characters inside a URL scheme.
URL_IGNORED = re.compile(r"[\x00-\x20\x7f]")
SCRIPT_TEXT = re.compile(r"<\s*script", re.I)
# The browser-enforced policy the page must declare, first in <head>. The rules
# below are defence in depth: this policy is what stops a parser differential.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' https://img.shields.io; "
       "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'")
# A CSS url() in an attribute (SVG fill, filter, mask) that leaves the page.
EXTERNAL_CSS_URL = re.compile(r"url\(\s*['\"]?\s*(?:[a-z][a-z0-9+.-]*:|//|\\\\)", re.I)
STAR_BADGE = "https://img.shields.io/github/stars/vulngraph/vulngraph?style=flat&label=stars&color=6ce3ca&labelColor=172326"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.urls = []
        self.scripts = []
        self.script_tags = 0
        self.in_script = False
        self.svg = 0
        self.head = False
        self.head_first = None
        self.csp = 0
        self.h1 = 0
        self.viewport = False
        self.description = False
        self.title = False
        self.lang = False

    def handle_starttag(self, tag, attrs):
        # Browsers keep the FIRST of two same-named attributes, a dict the last.
        names = [name for name, _ in attrs]
        assert len(names) == len(set(names)), f"Duplicate attribute on <{tag}>: {names}"
        attrs = dict(attrs)
        if self.head and self.head_first is None:
            self.head_first = (tag, attrs)
        self.head |= tag == "head"
        if tag == "html":
            self.lang = attrs.get("lang") == "en"
        if tag == "title":
            self.title = True
        if tag == "h1":
            self.h1 += 1
        assert tag not in BANNED_TAGS, f"Unexpected active content: {tag}"
        for name, value in attrs.items():
            assert not name.startswith("on"), f"Inline event handler: {name}"
            assert name != "style", f"Unexpected attribute: {name}"
            assert not EXTERNAL_CSS_URL.search(value or ""), f"External url() in {name}"
            scheme = URL_IGNORED.sub("", value or "").lower()
            assert not scheme.startswith(("javascript:", "vbscript:")), f"Script URL in {name}"
        if tag == "script":
            self.script_tags += 1
            src = attrs.get("src") or ""
            assert not self.svg, "Script inside <svg>"
            assert set(attrs) <= SCRIPT_ATTRS and "src" in attrs, f"Script attributes must be src and optional defer: {sorted(attrs)}"
            assert attrs.get("defer") in (None, ""), "defer takes no value"
            assert SCRIPT_SRC.fullmatch(src), f"Script must be a relative same-origin .js file: {src!r}"
            self.scripts.append(src)
            self.in_script = True
        if tag == "svg":
            self.svg += 1
        if "id" in attrs:
            assert attrs["id"] not in self.ids, f"Duplicate ID: {attrs['id']}"
            self.ids.add(attrs["id"])
        if "http-equiv" in attrs:
            # The one http-equiv is the policy; refresh and the rest stay banned.
            assert tag == "meta" and attrs == {"http-equiv": "Content-Security-Policy", "content": CSP}, f"Unexpected http-equiv: {attrs}"
            self.csp += 1
        if tag == "meta":
            self.viewport |= attrs.get("name") == "viewport"
            self.description |= attrs.get("name") == "description" and bool(attrs.get("content"))
        if tag == "img":
            assert "alt" in attrs, "Image requires alt text (empty only for decorative images)"
            assert "width" in attrs and "height" in attrs, "Image dimensions must reserve layout space"
        if tag == "link" and attrs.get("rel") == "canonical":
            assert set(attrs) == {"rel", "href"}, f"Canonical link takes only rel and href: {sorted(attrs)}"
        canonical = tag == "link" and attrs.get("rel") == "canonical"
        for key in URL_ATTRS:
            if key in attrs:
                self.urls.append((tag, key, attrs[key], canonical, self.svg > 0))
        for key in SRCSET_ATTRS:
            for candidate in (attrs.get(key) or "").split(","):
                for url in candidate.split()[:1]:
                    self.urls.append((tag, key, url, False, self.svg > 0))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.in_script = False
        if tag == "svg":
            self.svg -= 1

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False
        if tag == "svg" and self.svg:
            self.svg -= 1

    def handle_data(self, data):
        assert not (self.in_script and data.strip()), "Inline script content"
        # An SVG <title> is an HTML integration point: a browser parses markup
        # in it, while this parser reads it as text.
        assert not (self.svg and self.lasttag == "title" and "<" in data), "Markup inside an SVG <title>"


def check(html, root=ROOT):
    """Assert every rule over one page; returns the parsed page."""
    # Cloudflare, in front of the site, rewrites any address outside email_off into
    # "[email protected]", which breaks a copied command.
    # A browser ends "<![CDATA[" in HTML content at the first ">", this parser at "]]>".
    assert "<![" not in html, "CDATA or other <![ markup"
    outside = re.sub(r"<!--email_off-->.*?<!--/email_off-->", "", html, flags=re.S)
    for address in EMAIL.findall(outside):
        raise AssertionError(f"Wrap {address} in <!--email_off-->...<!--/email_off--> or Cloudflare rewrites it")

    page = Page()
    page.feed(html)
    page.close()
    # "<script" text the parser did not read as a script element (in a comment,
    # CDATA, a title, a broken tag) is markup this check cannot vouch for.
    assert len(SCRIPT_TEXT.findall(html)) == page.script_tags, "Script markup outside a script element"
    assert page.h1 == 1 and page.title and page.viewport and page.description and page.lang
    assert page.csp == 1, f"Expected exactly one Content-Security-Policy meta, found {page.csp}"
    assert page.head_first == ("meta", {"http-equiv": "Content-Security-Policy", "content": CSP}), "The policy must be the first element in <head>"
    for tag, attr, url, canonical, in_svg in page.urls:
        parsed = urlsplit(url)
        # A backslash reads as a slash, so "\\host" and "/\\host" are external.
        if parsed.scheme or parsed.netloc or "\\" in url or url.strip() != url:
            assert parsed.scheme == "https" and parsed.netloc, f"Non-HTTPS or malformed destination: {url!r}"
            # External URLs are HTML links a person follows, the canonical
            # address and the star badge; nothing else the browser would load.
            if tag == "img" and attr == "src":
                assert url == STAR_BADGE, f"Only the public repository star badge may be external: {url}"
            else:
                assert not in_svg and ((tag == "a" and attr == "href") or (canonical and attr == "href")), f"External resource: <{tag} {attr}={url!r}>"
            continue
        assert not url.startswith("//"), f"Protocol-relative URL: {url}"
        ids = page.ids
        if parsed.path:
            target = (root / unquote(parsed.path)).resolve()
            assert target.is_relative_to(root.resolve()) and target.exists(), f"Missing or unsafe local path: {url}"
            if parsed.fragment and target.suffix == ".html":
                ids = ids_of(target.read_text())
        if parsed.fragment:
            assert parsed.fragment in ids, f"Missing anchor: {url}"
    return page


def ids_of(html):
    """The element IDs of another page, for a link to one of its anchors."""
    other = Page()
    other.feed(html)
    other.close()
    return other.ids


def pages(root=ROOT):
    """Every published page: each .html file at the top of website/."""
    return sorted(root.glob("*.html"))


if __name__ == "__main__":
    for path in pages():
        page = check(path.read_text())
        print(f"{path.name}: {len(page.urls)} links/assets, {len(page.scripts)} same-origin script(s), semantic metadata, no inline or external scripts")
    print("Website checks passed")
