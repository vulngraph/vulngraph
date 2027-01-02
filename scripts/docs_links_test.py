import unittest
from types import SimpleNamespace

from docs_links import DOCS, is_excluded, on_page_markdown, on_post_page, published_link


class DocumentationLinksTest(unittest.TestCase):
    def test_local_document_and_fragment_stay_local(self):
        self.assertEqual("getting-started.md#5-keep-the-data-fresh", published_link("getting-started.md#5-keep-the-data-fresh", DOCS / "index.md"))

    def test_repository_file_and_directory_links_resolve(self):
        self.assertEqual("https://github.com/vulngraph/vulngraph/blob/main/README.md#quickstart", published_link("../README.md#quickstart", DOCS / "index.md"))
        self.assertEqual("https://github.com/vulngraph/vulngraph/tree/main/internal", published_link("../internal", DOCS / "index.md"))

    def test_excluded_docs_link_to_repository(self):
        self.assertEqual("https://github.com/vulngraph/vulngraph/blob/main/docs/adr/117-per-scope-sync.md#scope", published_link("adr/117-per-scope-sync.md#scope", DOCS / "index.md"))
        self.assertEqual("https://github.com/vulngraph/vulngraph/blob/main/docs/invariants.md", published_link("invariants.md", DOCS / "index.md"))
        self.assertEqual("https://github.com/vulngraph/vulngraph/tree/main/docs/adr", published_link("adr/", DOCS / "index.md"))
        self.assertEqual("getting-started.md", published_link("getting-started.md", DOCS / "index.md"))
        self.assertFalse(is_excluded(DOCS / "adr-example.md"))
        self.assertFalse(is_excluded(DOCS / "invariants.md.extra"))

    def test_external_and_missing_links_are_not_disguised(self):
        for url in ("missing.md", "https://example.com/x", "#heading", "../../../../outside.md"):
            self.assertEqual(url, published_link(url, DOCS / "index.md"))

    def test_fenced_examples_are_not_rewritten(self):
        page = SimpleNamespace(file=SimpleNamespace(abs_src_path=str(DOCS / "index.md")))
        code = "```markdown\n[source](../README.md)\n```\n"
        result = on_page_markdown(code + "[source](../README.md)\n", page)
        self.assertTrue(result.startswith(code))
        self.assertIn("https://github.com/vulngraph/vulngraph/blob/main/README.md", result)

    def test_reference_style_links_keep_the_anchor(self):
        page = SimpleNamespace(file=SimpleNamespace(abs_src_path=str(DOCS / "README.md")))
        result = on_page_markdown("[deployment]: ../deploy/README.md#external-datastores\n", page)
        self.assertEqual("[deployment]: https://github.com/vulngraph/vulngraph/blob/main/deploy/README.md#external-datastores\n", result)

    def test_multiline_label(self):
        page = SimpleNamespace(file=SimpleNamespace(abs_src_path=str(DOCS / "README.md")))
        result = on_page_markdown("[External\ndatastores](../deploy/README.md#external-datastores)", page)
        self.assertEqual("[External\ndatastores](https://github.com/vulngraph/vulngraph/blob/main/deploy/README.md#external-datastores)", result)

    def test_page_body_is_excluded_from_cdn_email_obfuscation(self):
        html = '<html><head><title>x</title></head><body class="md">\n<code>--email you@example.com</code>\n</body></html>'
        result = on_post_page(html, None)
        self.assertEqual('<html><head><title>x</title></head><body class="md"><!--email_off-->\n<code>--email you@example.com</code>\n<!--/email_off--></body></html>', result)


if __name__ == "__main__":
    unittest.main()
