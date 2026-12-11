"""Validate the static artifact without network access or build dependencies."""

from html.parser import HTMLParser
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1] / "website"
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# A script names a plain relative path: no query, fragment, scheme, escape or space.
SCRIPT_SRC = re.compile(r"[A-Za-z0-9._/-]+\.js")
SCRIPT_ATTRS = {"src", "defer", "async", "type"}
URL_ATTRS = ("href", "src", "xlink:href")
# Browsers drop ASCII whitespace and control characters inside a URL scheme.
URL_IGNORED = re.compile(r"[\x00-\x20\x7f]")
STAR_BADGE = "https://img.shields.io/github/stars/vulngraph/vulngraph?style=flat&label=stars&color=6ce3ca&labelColor=172326"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.urls = []
        self.scripts = []
        self.in_script = False
        self.h1 = 0
        self.viewport = False
        self.description = False
        self.title = False
        self.lang = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "html":
            self.lang = attrs.get("lang") == "en"
        if tag == "title":
            self.title = True
        if tag == "h1":
            self.h1 += 1
        # <base> would re-point every relative URL, the script's included.
        assert tag not in {"iframe", "form", "object", "embed", "base"}, f"Unexpected active content: {tag}"
        # The only script is a same-origin file under website/, named by a
        # relative src. Inline code, handlers and javascript: URLs stay banned.
        for name, value in attrs.items():
            assert not name.startswith("on"), f"Inline event handler: {name}"
            scheme = URL_IGNORED.sub("", value or "").lower()
            assert not scheme.startswith(("javascript:", "vbscript:")), f"Script URL in {name}"
        if tag == "meta":
            assert (attrs.get("http-equiv") or "").strip().lower() != "refresh", "meta refresh"
        if tag == "script":
            src = attrs.get("src") or ""
            # An SVG script loads from href or xlink:href, so only src is allowed.
            assert set(attrs) <= SCRIPT_ATTRS, f"Script attributes beyond {sorted(SCRIPT_ATTRS)}: {sorted(set(attrs) - SCRIPT_ATTRS)}"
            assert (attrs.get("type") or "text/javascript") in {"text/javascript", "module"}, f"Script type: {attrs.get('type')}"
            assert SCRIPT_SRC.fullmatch(src) and not src.startswith("/"), f"Script must be a relative same-origin .js file: {src!r}"
            self.scripts.append(src)
            self.in_script = True
        if "id" in attrs:
            assert attrs["id"] not in self.ids, f"Duplicate ID: {attrs['id']}"
            self.ids.add(attrs["id"])
        if tag == "meta":
            self.viewport |= attrs.get("name") == "viewport"
            self.description |= attrs.get("name") == "description" and bool(attrs.get("content"))
        if tag == "img":
            assert "alt" in attrs, "Image requires alt text (empty only for decorative images)"
            assert "width" in attrs and "height" in attrs, "Image dimensions must reserve layout space"
        for key in URL_ATTRS:
            if key in attrs:
                self.urls.append((tag, key, attrs[key], (attrs.get("rel") or "").lower()))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.in_script = False

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        assert not (self.in_script and data.strip()), "Inline script content"


def check(html, root=ROOT):
    """Assert every rule over one page; returns the parsed page."""
    # Cloudflare, in front of the site, rewrites any address outside email_off into
    # "[email protected]", which breaks a copied command.
    outside = re.sub(r"<!--email_off-->.*?<!--/email_off-->", "", html, flags=re.S)
    for address in EMAIL.findall(outside):
        raise AssertionError(f"Wrap {address} in <!--email_off-->...<!--/email_off--> or Cloudflare rewrites it")

    page = Page()
    page.feed(html)
    page.close()
    assert page.h1 == 1 and page.title and page.viewport and page.description and page.lang
    for tag, attr, url, rel in page.urls:
        parsed = urlsplit(url)
        if parsed.scheme or parsed.netloc:
            assert parsed.scheme == "https", f"Non-HTTPS destination: {url}"
            # External URLs are links a person follows, the canonical address,
            # and the star badge; nothing else the browser would load.
            if tag == "img" and attr == "src":
                assert url == STAR_BADGE, f"Only the public repository star badge may be external: {url}"
            else:
                assert (tag == "a" and attr == "href") or (tag == "link" and rel == "canonical"), f"External resource: <{tag} {attr}={url!r}>"
            continue
        if parsed.path:
            target = (root / unquote(parsed.path)).resolve()
            assert target.is_relative_to(root.resolve()) and target.exists(), f"Missing or unsafe local path: {url}"
        if parsed.fragment:
            assert parsed.fragment in page.ids, f"Missing anchor: {url}"
    return page


if __name__ == "__main__":
    page = check((ROOT / "index.html").read_text())
    print(f"Website checks passed: {len(page.urls)} links/assets, {len(page.scripts)} same-origin script(s), semantic metadata, no inline or external scripts")
