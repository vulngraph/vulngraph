# ADR 106 — OAuth for MCP clients, with Vulngraph as the authorization server

**Status:** accepted (2026-12-12) · builds on ADR 100 (agent sign-in) and ADR 105 (limits)

## Context

An MCP client reached `POST /api/mcp` only with a static `gph_` key a person pasted into its
config, or a `gpa_` token from a registered workload identity. Current MCP clients (Claude,
Claude Code, Cursor, Codex and others) instead expect the MCP authorization flow: on a 401 they
read the server's protected resource metadata (RFC 9728), find its authorization server, register
themselves, send the person through a browser consent, and get a short-lived token. The transport
was also an older revision: no notifications, no protocol version negotiation, and no answer to
`GET`.

## Decision

**Vulngraph is the authorization server for its own MCP endpoint** (`internal/app/mcpauth`),
switched on by `MCP_OAUTH_ISSUER`, the externally reachable https base URL. Nothing is built from
the request's `Host`.

- **Discovery.** `/.well-known/oauth-protected-resource` (and the path-suffixed
  `/.well-known/oauth-protected-resource/api/mcp`) names the resource `<issuer>/api/mcp` and the
  issuer. A 401 on `POST /api/mcp` carries `WWW-Authenticate: Bearer resource_metadata="…"`.
  `/.well-known/oauth-authorization-server` is RFC 8414 metadata, with `S256` the only PKCE method.
- **Registration.** `POST /oauth/register` (RFC 7591) takes public clients only (no client
  secret), a printable name (no control, format such as bidi or zero-width, private-use or
  separator character, at least one visible character, at most three combining marks in a row), and redirect URIs that are https, http on a loopback host, or a native
  app's own scheme: one in reverse-DNS form (`com.example.app:/cb` or `com.example.app://host/cb`,
  RFC 8252 section 7.1) or a known IDE's (`cursor`, `vscode`, `vscode-insiders`, `windsurf`,
  `claude`, `zed`, plus any the operator lists in `MCP_OAUTH_EXTRA_REDIRECT_SCHEMES`). No other
  scheme is accepted, and a dotted one whose first label is a known handler family (`ms-*`,
  `microsoft*`, `x-apple*`, `x-safari*`) is refused too, so no operating-system handler (`smb:`,
  `search-ms:`, `ms-msdt:`, `x-safari-https:`, `microsoft-edge:`, `intent:` and the like) can
  receive a code. At most 1000 clients, counted under an advisory lock so concurrent
  registrations cannot overshoot; 30 requests a minute per address and, when `TRUSTED_PROXY_CIDRS` and `CLIENT_IP_HEADER` are both set so the client
  address can be trusted, 50 registrations a day per address (an IPv6 one by its /64). Without it,
  behind an ingress every caller would share one address and one caller could spend the day's
  budget for everyone, so the daily cap is off and `serve` logs a warning. A
  client gets nothing until a person approves it. The sweep first deletes every grant that can no
  longer authenticate (revoked, past its maximum age, or holding no live code or token; a secret
  spent in the last minute still counts, so a refresh in flight is not swept). A client that never
  got a grant is deleted a day after it registered: a pending consent, which anyone can open, does
  not keep it. A client that was granted is kept, with or without a live grant, until
  `last_granted_at` plus `MaxGrantAge` plus `RefreshTokenTTL`, so an MCP client that keeps its
  client id is approved again rather than stranded; the 1000-client cap still bounds the
  registry. Storing a grant stamps `last_granted_at` on the client row in the same transaction,
  so a sweep running alongside an approval waits for it and then keeps the client. A token
  request whose secret cannot be spent and whose client is no longer registered gets
  `invalid_client`, so the client registers again. An admin lists the registry and removes a client with every
  grant and token under it (`GET /api/oauth/clients`, `DELETE /api/oauth/clients/{id}`, Settings →
  MCP). Client ID metadata documents are not supported: fetching a client-chosen URL from the
  server is an SSRF surface this does not need.
- **Consent.** `GET /oauth/authorize` checks the client and its exact redirect URI (any port for a
  loopback one, RFC 8252), requires PKCE S256 and the resource, and holds the request for ten
  minutes, at most 50 per client (counted under the client's advisory lock); the browser goes to
  `/oauth/consent`. A store failure looking up the client is a server error, never
  `invalid_client`. The metadata and the 401
  challenge name every scope, so a client asks for all of them and the person grants any role up to
  their own, read by default. A refusal with a bad client or redirect is shown,
  never redirected. The signed-in person (never a key, a token or the bypass admin) sees the
  client's self-chosen name and the full redirect URI, scheme included. It is called a program on
  their own computer only for http on a loopback host (a native app's scheme is whatever app
  claims it, even with host `localhost`), with a warning for a native app's scheme and another for
  a remote host. The person picks the role (no higher than the client asked for or they hold) and optional tool
  and account limits (ADR 105).
- **Tokens.** `POST /oauth/token` redeems a one-minute, single-use code with its PKCE verifier,
  client and redirect URI, for a one-hour `gpo_` access token and a 30-day `gpr_` refresh token.
  Refresh tokens rotate; presenting a spent code or refresh token again revokes the grant and
  every token under it (a failure to look the secret up is logged at error, since a replay may go
  unanswered). A refresh is refused when the owner is disabled, and a grant ends 90 days after the
  person approved it however often it is refreshed (`MaxGrantAge`, a constant): the person then
  approves the client again. Codes and tokens are stored as SHA-256 digests. The authorization response
  carries `iss` (RFC 9207).
- **What a token is.** `RequireAuth` resolves a `gpo_` token to the approving person, at the
  granted role capped at their current role, with the grant's limits, and refuses it on every
  route but `POST /api/mcp`, the resource it was issued for. It stops when the grant is revoked or
  the person is disabled. An agent behind it is named `oauth:<grant id>` in the proposal queue, so
  ADR 087 and ADR 104 apply unchanged: the person who approved the client cannot approve its fixes.
- **Grants.** Settings → MCP lists the person's connected clients (an admin can list everyone's)
  and disconnects them (`DELETE /api/oauth/grants/{id}`).
- **Transport.** The endpoint speaks MCP 2025-11-25 back to 2024-11-05, answering `initialize`
  with the client's version when supported, refusing an unsupported `MCP-Protocol-Version` header
  with 400, answering notifications with 202 and `ping`, and `GET`/`DELETE` with 405: it opens no
  server-to-client stream and keeps no session.

## Consequences

- Connecting a client is the URL and one browser approval; no key is pasted or stored by hand.
- A person can be tricked into approving a client that redirects to an attacker; the consent page
  shows the full redirect URI, warns when it is not an http loopback listener, and a token is limited to MCP, to the
  role chosen and to the limits set, and is revocable at once.
- Vulngraph does not delegate to the organisation's IdP as the MCP authorization server; the
  person signs in to Vulngraph as usual (password, Google, Okta, IAP or oauth2-proxy) and that
  session approves the client.
- Registration stays open, so a flood from many addresses can still fill the registry for up to a
  day; an admin clears it from Settings → MCP.
- `gph_` keys and `gpa_` tokens keep working for clients without OAuth and for workloads.
