"""Validate the static artifact without network access or build dependencies."""

from html.parser import HTMLParser
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1] / "website"
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
STAR_BADGE = "https://img.shields.io/github/stars/vulngraph/vulngraph?style=flat&label=stars&color=6ce3ca&labelColor=172326"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.urls = []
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
        assert tag not in {"script", "iframe", "form"}, f"Unexpected active content: {tag}"
        if "id" in attrs:
            assert attrs["id"] not in self.ids, f"Duplicate ID: {attrs['id']}"
            self.ids.add(attrs["id"])
        if tag == "meta":
            self.viewport |= attrs.get("name") == "viewport"
            self.description |= attrs.get("name") == "description" and bool(attrs.get("content"))
        if tag == "img":
            assert "alt" in attrs, "Image requires alt text (empty only for decorative images)"
            assert "width" in attrs and "height" in attrs, "Image dimensions must reserve layout space"
        for key in ("href", "src"):
            if key in attrs:
                self.urls.append((tag, key, attrs[key]))


html = (ROOT / "index.html").read_text()
# Cloudflare, in front of the site, rewrites any address outside email_off into
# "[email protected]", which breaks a copied command.
outside = re.sub(r"<!--email_off-->.*?<!--/email_off-->", "", html, flags=re.S)
for address in EMAIL.findall(outside):
    raise AssertionError(f"Wrap {address} in <!--email_off-->...<!--/email_off--> or Cloudflare rewrites it")

page = Page()
page.feed(html)
assert page.h1 == 1 and page.title and page.viewport and page.description and page.lang
for tag, attr, url in page.urls:
    parsed = urlsplit(url)
    if parsed.scheme or parsed.netloc:
        assert parsed.scheme == "https", f"Non-HTTPS destination: {url}"
        if tag == "img" or attr == "src":
            assert url == STAR_BADGE, f"Only the public repository star badge may be external: {url}"
        continue
    if parsed.path:
        target = (ROOT / unquote(parsed.path)).resolve()
        assert target.is_relative_to(ROOT.resolve()) and target.exists(), f"Missing or unsafe local path: {url}"
    if parsed.fragment:
        assert parsed.fragment in page.ids, f"Missing anchor: {url}"
print(f"Website checks passed: {len(page.urls)} links/assets, semantic metadata, static-only content")
