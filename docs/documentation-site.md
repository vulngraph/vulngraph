# Documentation publishing

The public documentation is a static Material for MkDocs site, built from the same
Markdown files reviewed in this repository. It has local search and assets, including
self-hosted Instrument Sans Variable and JetBrains Mono Variable WOFF2 fonts, with no
external font requests. It needs no running application, database, model API or analytics service.
The theme also requests public repository metadata from GitHub for its repository link;
no application inventory or connector credentials are involved.

## Build and check locally

Use Python 3.14 and the pinned documentation dependencies:

```sh
python3.14 -m venv .venv-docs
.venv-docs/bin/pip install -r requirements-docs.txt
.venv-docs/bin/python -m unittest discover -s scripts -p docs_links_test.py
.venv-docs/bin/mkdocs build --strict
.venv-docs/bin/mkdocs serve
```

Open the address printed by MkDocs. The build output is `.site/`, which is ignored
by Git. Edit source Markdown, not generated HTML. `mkdocs.yml` holds navigation and
theme settings. Internal documentation links stay local; links to source code and
deployment files outside `docs/` point to the repository through `scripts/docs_links.py`.

CI builds the site and checks links. The GitHub Pages workflow deploys only from
`main`, after its own strict build, when documentation inputs change or when manually
dispatched. Pull requests do not receive Pages deployment permissions. Documentation
builds do not run application performance benchmarks.

## GitHub Pages and the custom domain

The intended public hostname is **docs.vulngraph.ai**. This documentation site is separate
from the application and does not change the apex domain's authentication or routing.

1. In the `vulngraph/vulngraph` repository, enable Pages with **GitHub Actions** as the
   publishing source. Set the custom domain to `docs.vulngraph.ai`.
2. In Cloudflare DNS, add a **CNAME** named `docs`, targeting **vulngraph.github.io**.
   Use **DNS only** while GitHub validates the domain and provisions its certificate.
   The target is the organization hostname, not a repository path or an HTTPS URL.
3. Remove a conflicting record for `docs` if one exists. Leave apex, mail and application
   records unchanged. Ensure a Cloudflare Access policy does not require login for this
   public documentation hostname.
4. Once GitHub's DNS check and certificate provisioning complete, enable **Enforce HTTPS**
   in Pages settings. Check the homepage, a deep documentation link and search over HTTPS.

For additional domain ownership protection, follow GitHub's verification procedure and
publish the exact TXT value GitHub supplies. Do not invent or copy another domain's token.

The custom domain is a GitHub Pages setting. A `CNAME` file alone does not configure
domains for Actions-based publication. DNS and certificate propagation can take time;
a successful static build does not establish that the custom hostname is reachable.

See GitHub's official [custom workflow guide](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages),
[custom domain guide](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site)
and [domain verification guide](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/verifying-your-custom-domain-for-github-pages).
