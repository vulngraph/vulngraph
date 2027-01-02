"""Keep the published documentation usable: repository-relative source links resolve,
and example addresses reach readers as written."""

from functools import lru_cache
from pathlib import Path
import re
from urllib.parse import quote, unquote, urlsplit, urlunsplit


REPO = Path(__file__).resolve().parents[1]
DOCS = REPO / "docs"
LINK = re.compile(r"(?<!!)\[([^\]]+)\]\(([^\s)]+)([^)\n]*)\)")
REFERENCE = re.compile(r"^(\s{0,3}\[[^\]]+\]:\s*)(\S+)(.*)$", re.M)
BODY = re.compile(r"(<body\b[^>]*>)(.*)(</body>)", re.S)


@lru_cache(maxsize=1)
def excluded_docs():
    # MkDocs is the source of truth. Require its literal block format so a
    # future configuration change fails visibly instead of publishing bad links.
    config = (REPO / "mkdocs.yml").read_text(encoding="utf-8")
    match = re.search(r"^exclude_docs: \|[ \t]*\n((?:[ \t]+[^\n]*\n|\n)*)", config, re.M)
    if not match:
        raise ValueError("mkdocs.yml must contain an exclude_docs literal block")
    paths = tuple(line.strip() for line in match[1].splitlines() if line.strip() and not line.lstrip().startswith("#"))
    for path in paths:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/?", path) or any(part in (".", "..") for part in path.split("/")):
            raise ValueError(f"Unsupported exclude_docs pattern: {path!r}")
    return paths


def is_excluded(target):
    relative = target.relative_to(DOCS).as_posix()
    return any(relative == path.rstrip("/") or (path.endswith("/") and relative.startswith(path))
               for path in excluded_docs())


def published_link(url, source_file):
    parts = urlsplit(url)
    if parts.scheme or parts.netloc or not parts.path or parts.path.startswith("/"):
        return url
    target = (source_file.parent / unquote(parts.path)).resolve()
    if not target.is_relative_to(REPO) or not target.exists():
        return url  # Let MkDocs report unresolved documentation links.
    if target.is_relative_to(DOCS) and not is_excluded(target):
        if target.is_dir() and (target / "README.md").is_file():
            return urlunsplit(("", "", parts.path.rstrip("/") + "/README.md", parts.query, parts.fragment))
        if target.is_file():
            return url
    kind = "tree" if target.is_dir() else "blob"
    return urlunsplit(("https", "github.com", "/vulngraph/vulngraph/" + kind + "/main/" + quote(target.relative_to(REPO).as_posix()), parts.query, parts.fragment))


def on_page_markdown(markdown, page, **kwargs):
    source = Path(page.file.abs_src_path)
    # Code examples retain their literal paths, including fenced Markdown samples.
    output = []
    prose = []
    fence = None

    def flush():
        text = "".join(prose)
        text = LINK.sub(lambda m: f"[{m[1]}]({published_link(m[2], source)}{m[3]})", text)
        output.append(REFERENCE.sub(lambda m: m[1] + published_link(m[2], source) + m[3], text))
        prose.clear()

    for line in markdown.splitlines(keepends=True):
        match = re.match(r"^\s{0,3}(`{3,}|~{3,})", line)
        if match:
            flush()
            token = match[1]
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
            output.append(line)
            continue
        if fence is None:
            prose.append(line)
        else:
            output.append(line)
    flush()
    return "".join(output)


def on_post_page(output, page, **kwargs):
    # The site is served through Cloudflare, whose Email Address Obfuscation
    # replaces every address with "[email protected]" and a script, so a copied
    # `--email you@example.com` command breaks. The docs hold only example
    # addresses; email_off leaves them as written.
    return BODY.sub(r"\1<!--email_off-->\2<!--/email_off-->\3", output, count=1)
