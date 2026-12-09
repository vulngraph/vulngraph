# ADR 100 — Federated agent sign-in: workload identity in, short-lived token out

**Status:** accepted

## Context

An agent that calls the API or MCP endpoint today holds a static `gph_` API key. A key
is a long-lived secret that has to be created by a person, stored where the agent can
read it, rotated by hand and, when leaked, revoked by its owner. Most platforms an agent
runs on can already prove who it is without a secret: a Kubernetes service-account
token, a CI job's OIDC token, a cloud identity token. Letting the agent present that
proof removes the stored secret.

The platform's other rules must not move: an agent acts as an API key does (ADR 087),
approval of a state-changing cloud action still needs a person, and an agent holding
any credential cannot create further credentials.

## Decision

**Off by default.** `AGENT_FEDERATION_ENABLED=true` turns it on. Off, the exchange
route is a 404, an identity cannot be created, and a `gpa_` token is refused. API keys
are unaffected either way. `BYPASS_AUTH` keeps it off.

**An admin registers an agent identity**: a name, an `issuer` (https URL), an
`audience`, a `subject`, a `scope` (`read`, `write` or `admin`; not the restricted
`inventory` and `runtime_events` scopes, which exist for a customer's own forwarder
that holds a static key) and a `max_ttl_seconds` (default 900, at most 3600).
The identity is owned by the admin who created it. `(issuer, audience, subject)` is
unique. All three are matched **exactly** against the workload token: no wildcards, no
prefixes. Only `enabled` can be changed afterwards; changing what an identity trusts
means deleting it and creating another, so no edit can quietly widen it.

**`POST /api/auth/agent-token` exchanges a workload token for an access token.** The
caller is unauthenticated; the verified token is the credential. The steps:

1. Read `iss`, `sub` and `aud` from the token without trusting them, only to find the
   registered identity it claims to be. No match (including a disabled identity or a
   disabled owner) refuses the exchange before any network request, so an unregistered
   issuer cannot make Vulngraph fetch anything.
2. Fetch the issuer's OIDC discovery document and key set through `safenet.New`
   (private addresses refused, redirects off https refused), https only, bounded
   response size, per-request timeout, keys cached for an hour and refetched at most once a
   minute for an unknown `kid`. The discovery `issuer` must equal the registered issuer
   exactly. This reuses the key handling of the oauth2-proxy ID-token verifier
   (`internal/app/auth/idtoken.go`) rather than a second JWT implementation, and the same
   `golang-jwt` dependency.
3. Verify the signature with an asymmetric allow-list (RS256, RS384, RS512, PS256, ES256,
   ES384); `none` and every HS* algorithm are refused, so a token signed with the issuer's
   public key as an HMAC secret fails.
4. Require `iss` equal to the issuer, the registered audience among `aud`, `exp` present
   and in the future, `nbf` and `iat` not in the future (30 seconds of skew), `iat` (if
   present) at most 24 hours old, and `exp` at most 24 hours ahead.
5. Require the verified `sub` to equal the registered subject.
6. Mint an opaque random token, `gpa_` plus 64 hex characters (256 bits). Only its
   SHA-256 is stored. Its lifetime is `min(requested_ttl_seconds, max_ttl_seconds)` from
   now.

**The workload token's own `exp` is not a cap on the access token's lifetime.** The
workload token proves identity at one instant; its lifetime is the issuing platform's
choice (GitHub's is minutes, a Kubernetes one an hour). Capping on it would make the
access token's life depend on a value this project does not control and would force
agents to exchange on every platform rotation. The identity's `max_ttl_seconds` is the
bound the admin sets and can read.

Every failure after the body parses is the same 401, whichever step failed; the reason
is logged and, once an identity matched, audited, without the token.

**A `gpa_` token is an API key to every check.** `RequireAuth` resolves it to the same
`APIKeyRecord` a `gph_` key becomes, with the identity's scope capped at the owner's
current role, so every rule keyed on `auth.APIKeyFromContext` applies without a second
list: sessions-only routes (`RequireSession`), notes and expected marks stored as
proposed, the suppress limits, and above all the executor, where `execute_action` needs
an approval token minted by a different human admin. REST and MCP share the path. Each
request re-checks that the token is unexpired, its identity is enabled and its owner is
not disabled (a deleted owner takes the identity with them, by cascade). Deleting an
identity, or disabling it, removes its tokens; enabling again does not revive them.

**Admin routes take a session.** Creating, enabling, disabling and deleting an identity
are admin-only and refused to any API key or agent token, like creating a key or a
user: otherwise an admin-scoped agent could register a second identity that outlives the
first.

**Housekeeping.** An identity holds at most 500 unexpired tokens; each exchange first
deletes that identity's expired rows. There is no sweeper: the table is bounded per
identity and small.

**Audit.** `agent_identity.create`, `.delete`, `.enable`, `.disable` and
`.exchange` (identity id, issuer, subject, token id, expiry), and
`agent_identity.exchange_failed` (issuer, reason class). A failed exchange is audited only
once a registered identity matched; before that it is logged. Anyone who knows a registered
identity's issuer, audience and subject can still cause failure rows (a token with a bad
signature reaches the verifier), so the rows are bounded to 10 per identity per minute per
process; the rest are logged and counted, and the next row written carries `suppressed_failures`.
Rows the executor, notes and suppressions write themselves also carry `api_key_id` and
`agent_identity_id`, so two identities of one owner are distinguishable there.

## Deliberately out

- **Wildcard or prefix subjects** (`repo:org/*`). Useful for CI, but one registration
  would then admit every branch, fork-safe or not. Each subject is a separate, visible row.
- **Per-estate or per-tool scoping.** A token carries an application role scope, like a
  key. Finer scopes belong to the general agent-access work on the roadmap.
- **Brokering cloud credentials.** An agent token reaches Vulngraph's API only; it never
  yields credentials for a connected cloud.
- **Human approval per exchange.** The point is to remove the stored secret; a person
  approves the registration, and state changes keep their own per-action approval.
- **Replay protection by `jti`.** A stolen workload token can be exchanged until its own
  expiry. See the threat model.

## Consequences

- No JWT dependency is added; the verifier shares the existing `idTokenVerifier`.
- `agent_identities` and `agent_tokens` tables (migration 00024).
- A federated agent leaves the same audit footprint as a key, with `agent_identity_id`
  alongside `api_key_id` (the id of the token row) in the request's audit rows.
- An admin who creates an identity is its accountable owner. Disabling or deleting them stops
  or removes the identity; demoting them lowers its tokens to their new role, it does not stop them.
- Issuing a token takes a row lock on the identity, with a revocation generation captured when the
  identity was chosen, so a disable (or a disable and re-enable) during an exchange refuses it and
  the 500-token cap holds under concurrency.
- The exchange answers 401 for every authentication refusal. It answers 429 when the identity is at
  its token cap (the caller's token already verified, so the status reveals nothing new), 400 for a
  malformed body and 500 for an infrastructure failure; response time differs between registered
  and unregistered identities.
