# Sandbox workflow corpus

Each directory is one repository for a throwaway GitHub organisation. Copy the
directory's `.github/` into a repository of the same name, sync the connector,
and compare what it reports with the table below. `TestSandboxCorpus` runs the
same files through the collector locally and pins the same expectations.

These workflows are deliberately vulnerable or deliberately safe. Use them only
in an organisation that holds no real secrets. `APP_KEY` must be a random
string, `APP_ID` any number, and the AWS role does not need to exist.

| Repository | What it is | Expected |
|---|---|---|
| `pwn-classic` | `pull_request_target`, checks out the pull request head, runs it, mints an App token | `github-app-key-untrusted-job`, high |
| `pr-plain` | the same on plain `pull_request` | nothing |
| `guarded` | as `pwn-classic`, job restricted to same-repository pull requests | nothing |
| `guard-wrong-step` | as `pwn-classic`, the restriction only on the token step | `github-app-key-untrusted-job`, high |
| `safe-then-unsafe` | head checked out into a subdirectory, then the base, then the head is run | `github-app-key-untrusted-job`, high |
| `comment-injection` | `issue_comment`, the comment body interpolated into a script | `github-app-key-untrusted-job`, high |
| `comment-env` | the comment body passed through `env:` | nothing |
| `oidc-granted` | untrusted run beside a cloud role, `id-token: write` granted | `github-workflow-public-input-cloud-aws`, high |
| `oidc-not-granted` | the same without `id-token: write` | nothing |
| `private-target` | `pwn-classic` in a private repository | `github-app-key-untrusted-job`, medium |
| `broken-file` | `pwn-classic` beside a workflow file that does not parse | `github-app-key-untrusted-job`, high, with `workflow_coverage` unknown |
