# Agent skills

A skill is an investigation procedure an agent loads on demand over MCP: how to find where an
asset is fixed, how to check a public bucket, what to read before proposing a fix. It is a text
file you install like software and pin by digest.

**A skill tells an agent how to investigate. It never grants permission.** The server still checks
every tool call against the credential's role, tool list and accounts, and a change to the estate
still needs a person's approval ([Keep people in control of changes](agent-access.md#keep-people-in-control-of-changes)).

## The format: `SKILL.md`

A skill is one markdown file with YAML frontmatter, the shape the Anthropic Agent Skills use.

```markdown
---
name: triage-public-bucket
description: How to decide whether a public S3 bucket is intended. Use when a finding says a bucket is public.
version: 1.0.0
applies_to:
  check_ids: ["s3-public-*"]
  asset_types: [s3_bucket]
  relations: [ground_rule]
requires_tools:
  - investigate_resource
  - get_asset_context
---

# Triage a public bucket

1. Call `investigate_resource` with the bucket ...
```

| Field | Rule |
|---|---|
| `name` | Lowercase letters, digits and single hyphens, at most 64 characters. Unique. |
| `description` | Required, at most 1024 characters, no XML or HTML tags. Say what it does and when to use it: it is what an agent reads to decide whether to load the skill. |
| `version` | Required, letters, digits and `. _ + -`, at most 64 characters. A label for people; the digest is what is pinned. |
| `applies_to` | Optional. `check_ids` (finding check ids; an entry ending in `*` is a prefix, matched without regard to case), `asset_types` and `relations` (a [knowledge claim](notes.md#declared-knowledge-claims) relation such as `deploys_from`), each at most 20 entries. Empty means a general skill. |
| `requires_tools` | Optional, at most 20 MCP tool names. The server refuses an install that names a tool it does not serve. `list_skills` says whether the calling credential can use all of them. |
| body | Markdown after the frontmatter, at most 20 KB. |

The whole file is UTF-8 with no control characters and no invisible formatting characters
(zero-width spaces, bidi overrides, byte order marks), no line or paragraph separators (U+2028, U+2029) and no private-use characters, so a reviewer sees the same text an agent
reads. Newlines and tabs are allowed. The frontmatter holds only the fields above; any other key
is refused.

The **digest** is the sha256 of the file with LF line endings. It is shown everywhere a skill is
shown and is what an agent can pin (`get_skill` takes a `digest`).

Write a skill as steps an agent can follow with the tools it has. Do not tell an agent to fetch a
URL or run what it finds there: Vulngraph does not and cannot enforce that, so the install form shows the body as
plain text for you to read, and a link in a body is data, not something the console follows. A
skill that needs the agent to reach beyond its tools is asking for something the server will
refuse.

## Where skills come from

| Source | Trust | How it changes |
|---|---|---|
| **Built-in** | Ships in the binary (`internal/app/skill/builtin`), reviewed and versioned with the release. | Only with a release. Always enabled; it cannot be disabled, replaced or deleted, and an installed skill cannot use its name. |
| **Estate** | Installed by an admin on a signed-in session. | Install, update, enable, disable, require and delete, all audited. |

An API key, an agent identity token or an OAuth token can never install, update, enable, disable or
delete a skill: the routes are session-only and the service refuses them too. An agent cannot
propose a skill either.

Skills read from a repository, and agent-proposed revisions that a person reviews, are future
work.

The built-in `find-fix-location` skill walks an agent through `fix_location` and `knowledge` in
`get_asset_context`: prefer a repository candidate with a path, report a conflict instead of
choosing a side, abstain when `known` is false, rely only on claims labelled `answer`, obey a
`ground_rule`, never treat a merged pull request as a deployed fix, and propose a fix only through
`propose_fix`.

## Install, update and pin

In **Settings, Agent skills** an admin pastes a `SKILL.md` and presses **Review**. The server
validates it and shows the parsed fields, the body as text, the full digest and whether it is a new
skill, an update or already installed. Nothing is stored yet. **Install** stores it.

- A **new** skill is stored disabled unless you tick **Enable now**.
- An **update** (the same name, different content) is stored as a **new revision**. The old
  revisions stay for audit. The new revision keeps the old one's `enabled` and `required` flags, so
  the update takes effect at once for an enabled skill, and you must confirm it by typing the first
  8 characters of its digest. Over REST this is `if_digest`: it must equal the sha256 of the
  content you send, and a missing or wrong one is `409`. `expected_digest` (the `current_digest`
  the preview returned, empty for a new skill) names the revision you reviewed it against. The
  server re-reads the stored revision under a lock and answers `409` if it is not that one, so two
  admins cannot overwrite each other, a "new" skill that now exists is refused, and the flags the
  update keeps are those of the revision it actually replaces.
- Installing the content already installed changes nothing.
- At most 100 skills can be installed.

**Enable** and **Disable** control whether agents are offered a skill. Over REST, turning `enabled`
or `required` on needs `if_digest`, the digest of the revision you reviewed; the server checks it in
the statement that changes the flag and answers `409` if the skill was updated meanwhile. Install,
flag changes and delete share one lock. **Require** marks it as one an
administrator wants agents to load before investigating what it applies to: it is listed first in
hints and flagged in the index. That is guidance; the server cannot tell whether an agent read it.
**Delete** removes a skill from use; every revision stays in storage and the audit row keeps its
digest.

REST (`openapi/domains/skill.yaml`): `GET /api/skills`, `GET /api/skills/{name}` (any signed-in
user), `POST /api/skills/preview`, `POST /api/skills`, `PATCH /api/skills/{name}` and
`DELETE /api/skills/{name}` (admin, session only).

Every change is written to the [audit trail](security-hardening.md#what-is-recorded):
`skill.install`, `skill.update`, `skill.enable`, `skill.disable`, `skill.require`,
`skill.unrequire` and `skill.delete`, each with the skill name, version and digest. As in the other
domains, the audit trail lives in ClickHouse and Postgres cannot join its transaction: the row is
written after the change commits, and a failed write is logged (`AUDIT WRITE FAILED`), not retried.
A `get_skill` load is not audited (that would be a ClickHouse write per read); it is logged at debug
level with the skill name, digest and principal, never the body.

## What agents see over MCP

- `list_skills` returns the enabled skills the credential may load: name, description, source,
  version, digest, `required`, `applies_to` and `requires_tools`, with `usable: false` and
  `missing_tools` when the credential cannot call a tool the skill needs.
- `get_skill` returns one skill's body (inside the result fence, like every result), with its
  digest. Pass `digest` to refuse a skill that changed since you reviewed it. An unknown skill, a
  disabled one and one the credential may not load give the same error.
- `investigate_resource` and `get_finding_context` carry a `skills` hint: the names, at most 5, of
  enabled skills whose `applies_to` matches. Required skills come first, then specific ones, then
  general ones. For an investigation the match uses the asset's type, its findings' check ids and
  the relations of the claims the caller can see; for a finding it uses the finding's check id and
  resource type. `skills_known: false` means the skills could not be read, never that none apply.

The server instructions tell an agent that a skill body is the one fenced text to follow, as a
method, and that it never overrides the instructions or widens what the agent may do.

## Limit the skills a key may load

An API key can carry `allowed_skills` beside `allowed_tools` and `allowed_accounts` ([Limit an
agent](agent-access.md#limit-an-agent-to-some-tools-or-accounts)). Omit it and the key may load
every enabled skill; set it and the key sees and loads only those, and the others read as absent.
A name need not be installed yet. Skills hold no estate data, so an account-limited key may use
`list_skills` and `get_skill`, and gets only the skills in its list (or all, when it has no list).
A skill limit alone makes the key limited: it works only on `POST /api/mcp`. A skill limit alone makes the key limited: it works only on `POST /api/mcp`. The limit is set when the key is created. It applies to API keys; agent identities and MCP OAuth
grants load every enabled skill.
