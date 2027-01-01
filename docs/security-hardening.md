# Security hardening

Every flag in the [table below](#dangerous-flags) weakens authentication,
or transport checks, and each is off by default. Several deployment
defaults are not hardened and are yours to change:

- The Helm chart's NetworkPolicy is on, but serve's API port accepts every
  source until you name the ingress controller's namespace
  (`networkPolicy.ingressNamespace`), and egress is open
  ([Network policy](#network-policy)).
- The chart's bundled Postgres and ClickHouse are plaintext on the pod network
  until you give them certificates, and Docker Compose connects in plaintext on
  its own network ([Network policy](#network-policy)).
- The app's datastore users (serve and the worker) are not admins but can
  write every row the app writes, users and API keys included; the scanner's
  own users cannot ([Datastore users](#datastore-users)).
- Admin TOTP is optional unless `REQUIRE_ADMIN_TOTP=true` ([Admin MFA](#admin-mfa)).
- Everything is sealed under one key ([Encryption key](#encryption-key)).
- The audit trail is not tamper-proof ([Audit trail](#audit-trail)).
- Several outbound connections to third parties are on: package names and
  versions to OSV and the threat-intel feeds ([Network egress](configuration.md#network-egress)).
- Offboarding a person at the IdP does not end their Vulngraph API keys, or
  their sessions in direct Google or Okta mode ([Offboarding](#offboarding)).
- An admin cannot list or revoke another user's API key, only disable or
  delete the user who owns it ([A leaked API key](#a-leaked-api-key)).
- Admin API keys can create connectors, including ones using cloud roles that
  trust the deployment's AWS identity. Treat those keys as able to extend the
  accounts Vulngraph can access.

This page covers the switches and those choices. For a Helm install,
[`deploy/helm-values/hardened.yaml`](../deploy/helm-values/hardened.yaml) turns
on the chart's hardening values and sets `hardened: true`. The chart then
refuses to render while its NetworkPolicy leaves serve's port open to every
source, a datastore connection is plaintext, admin TOTP is off, or any flag in
the table below is set, as a chart value or an `extraEnv` entry. So that
nothing in a pod spec undoes those checks, it also refuses an `extraEnv` entry
that replaces a variable the chart sets, and any `extraEnvFrom` list. The
other defaults above (open egress,
the datastore users' grants, one sealing key, the audit trail, outbound OSV
and feed traffic, offboarding and API-key revocation) are outside what a chart
can check. The [production checklist](production-checklist.md) is the ordered
list of steps, each with a command to verify it.

## Dangerous flags

Each of these is off unless set to the exact value shown. None belongs on an
internet-reachable deployment unless the "safe only when" column holds.

| Variable | Effect | Safe only when |
|---|---|---|
| `BYPASS_AUTH=true` + `BYPASS_AUTH_I_UNDERSTAND=yes` | Every request runs as one synthetic admin (`admin@internal`, user id `00000000-0000-0000-0000-000000000000`). No session check. Everyone the gate lets through is that admin, so audit attribution collapses: every audit row names `admin@internal`, never the person. Cloud changes are refused (403) because no person is identified: executor runs over REST, Approve & run and stalled-run release. MCP `execute_action` is refused too: a call with an `approval_token` gets the same refusal, and one without fails asking for a second-admin grant, which cannot be minted under this flag. Second-admin grants cannot be minted either (the synthetic admin has no account age). Every other admin write (connectors and their mode, suppressions, policy, alert channels) still runs, unattributed. `serve` refuses to start when `BYPASS_AUTH=true` is set without `BYPASS_AUTH_I_UNDERSTAND=yes`, and logs a `SECURITY:` warning at startup. | A network-level auth gate (ZTNA, oauth2-proxy) fronts every path to the pod, or it is local dev on loopback. |
| `GRAPH_RPC_INSECURE=true` | The worker serves its internal graph RPC without `GRAPH_RPC_SECRET`, so any pod that can reach it can query the graph. Without this flag and without the secret, only the RPC listener refuses to start: the worker keeps running its jobs, logs `graph engine: internal RPC server exited`, and fails its readiness probe, since nothing serves `/internal/graph/ready`. | Local dev only. |
| `SCAN_ALLOW_INTERNAL_TARGETS=true` | No effect: it belonged to the retired external scanner and no code reads it. The chart still refuses to render with it set under `hardened: true`. | Never needed. |
| `COOKIE_INSECURE=true` | Drops the `Secure` attribute from the session and OAuth state cookies. | Plain-http local dev (Safari rejects `Secure` cookies on `http://localhost`). Never behind a real hostname. |
| `OAUTH2_PROXY_ALLOW_ANY_DOMAIN=true` | With `OAUTH2_PROXY=true`, accept any email the verified proxy sends. Without this flag and without `OAUTH2_PROXY_ALLOWED_DOMAINS`, the header path is denied. | The proxy's own allowlist is the only gate you want. |
| `OAUTH2_PROXY_TRUST_GROUPS=true` | In shared-secret-only oauth2-proxy mode, map `X-Auth-Request-Groups` to roles (`OIDC_*_GROUPS`). | nginx lists `X-Auth-Request-Groups` in `auth-response-headers`, so a client-sent copy is overwritten. |
| `OAUTH2_PROXY_OIDC_ALLOW_UNVERIFIED_EMAIL=true` | Accept oauth2-proxy ID tokens with no `email_verified` claim. The first token sign-in binds an existing account by email. | The IdP never lets users choose or change their email address. |
| `PASSWORD_LOGIN_BREAK_GLASS=true` | Keeps password login enabled when IAP or oauth2-proxy fronts the app, so a local password bypasses the proxy's MFA and offboarding. Without it password login returns 404 in those modes. `serve` logs a `SECURITY:` warning. | It is an emergency path for a few admin accounts with strong passwords and TOTP. |
| `APPROVAL_WEBHOOK_ALLOW_UNSIGNED=true` | serve sends `APPROVAL_WEBHOOK_URL` posts ("a human approved this decision") without an HMAC signature when `APPROVAL_WEBHOOK_SECRET` is unset, and logs a `SECURITY:` warning. Without this flag that combination fails startup. A receiver that acts on approvals cannot tell an unsigned post from a forgery. | The receiver authenticates Vulngraph some other way (mTLS, a private network path). |
| `OAUTH_REDIRECT_FROM_HOST=true` | An unset `GOOGLE_REDIRECT_URL` / `OKTA_REDIRECT_URL` is built from the request's `Host` and `X-Forwarded-Proto` instead of failing startup, so whoever controls those headers chooses the OAuth callback host. `serve` logs a `SECURITY:` warning. | Local dev only. |
| `DECISION_WEBHOOK_ALLOW_UNSIGNED=true` | The worker sends `DECISION_WEBHOOK_URL` posts without an HMAC signature when `DECISION_WEBHOOK_SECRET` is unset. Without this flag it skips the webhook and logs a `SECURITY:` error. | The receiver authenticates Vulngraph some other way (mTLS, a private network path). |
| `SMTP_ALLOW_PLAINTEXT=true` | The worker sends approval emails without TLS when the SMTP server offers no STARTTLS. Without it the send is refused (port `465` uses implicit TLS, any other port requires STARTTLS). The worker logs a `SECURITY:` warning. | The SMTP relay is on the same host or reached over a trusted private link. |
| `GOOGLE_ALLOW_ANY_DOMAIN=true` / `OKTA_ALLOW_ANY_DOMAIN=true` / `IAP_ALLOW_ANY_DOMAIN=true` | With the provider configured and no `*_ALLOWED_DOMAINS`, accept any account from that IdP (first sign-in provisioned as viewer unless named in `ADMIN_EMAILS` or a mapped group, and never as the bootstrap admin). Without this flag and without an allowlist, every sign-in through that provider is refused and `serve` logs a `SECURITY:` error at startup. | The IdP itself restricts who can obtain a token for your client (e.g. an Okta org with assignment required). |

### SSO roles

A domain allowlist decides who may sign in, not who is an admin. A first-time
Google, Okta, IAP or oauth2-proxy sign-in is provisioned as **viewer** unless:

- its email is in `ADMIN_EMAILS` (admin);
- it carries a group in `OIDC_ADMIN_GROUPS` (admin) or `OIDC_ANALYST_GROUPS`
  (analyst). Groups come from the Okta `groups` claim (Vulngraph requests the
  `groups` scope when a group mapping is set), the `groups` claim of a
  verified oauth2-proxy ID token, or — only with `OAUTH2_PROXY_TRUST_GROUPS=true`
  — the `X-Auth-Request-Groups` header. Google and IAP send no groups;
- **bootstrap:** no role mapping is configured (`ADMIN_EMAILS`,
  `OIDC_ADMIN_GROUPS` and `OIDC_ANALYST_GROUPS` all empty), the users table is
  empty, and the sign-in matched a named domain allowlist. Then the very first
  sign-in becomes admin, so a fresh install is administrable. The check and the
  insert run under one Postgres advisory lock, so two simultaneous first
  sign-ins cannot both win. An `*_ALLOW_ANY_DOMAIN` sign-in never qualifies: it
  could be a stranger racing you to be first. Once you configure a mapping you
  have said who administers, so a non-member never bootstraps. Set
  `ADMIN_EMAILS` on any install that is reachable before you sign in.

Existing users keep their role on every sign-in; promote or demote them in
Settings → Access → Users.

**Who may sign in at all.** The domain allowlist is the gate, plus:

- **Google: the hosted domain.** With `GOOGLE_ALLOWED_DOMAINS` set, the
  account's `hd` claim (the Google Workspace that manages it) must be in the
  list as well as its email's domain. A consumer Google account registered on
  a company address has no `hd` and is refused, as is one an offboarded person
  kept on their old address. List every Workspace domain your users' emails
  and `hd` claims may carry.
- **`OIDC_REQUIRED_GROUPS`** (Helm `config.oidcRequiredGroups`): when set,
  every SSO sign-in that starts a session, new or existing user, must carry
  one of these groups (from the same sources as `OIDC_ADMIN_GROUPS`), or it is
  refused with 403. Google and IAP send no groups, and shared-secret
  oauth2-proxy sends none without `OAUTH2_PROXY_TRUST_GROUPS=true`, so with it
  set they admit nobody. It is checked when a session starts, and with
  oauth2-proxy ID-token verification on every request too: each request
  carries a fresh token, so someone the token no longer shows in the group (or
  in an allowed domain or Workspace) has the session ended and is refused.
  Elsewhere someone removed from the group keeps a session they already hold
  until it expires (7 days) or `POST /api/users/{id}/revoke-sessions` ends it. Password login is not
  gated, and it changes no role. You can also restrict who may obtain a token
  at the IdP (Okta "assignment required", a Workspace OU behind IAP).

### Offboarding

Removing someone at the IdP does not reach Vulngraph. There is no SCIM or
deprovisioning sync, so:

- A role from `ADMIN_EMAILS` or IdP groups is applied only at the first sign-in.
  Removing a person from `OIDC_ADMIN_GROUPS` never demotes them.
- A session lasts 7 days from sign-in, with no idle timeout. In direct Google or
  Okta mode it survives the IdP account being disabled. Behind IAP or
  oauth2-proxy, the proxy stops their requests once its own session ends.
- An API key lives until its own expiry, at most `API_KEY_MAX_LIFETIME_DAYS`
  (default 90) after it was created. It is not tied to the IdP account.

What ends access is disabling the user in Vulngraph: Settings → Access → Users, or
`PATCH /api/users/{id}` with `{"disabled": true}` from an admin's signed-in
session (an API key is refused, and an admin cannot disable themselves or the
last active admin). That deletes their sessions in the same transaction
(`auth.user_disable` records how many). Their API keys are not deleted: they
stay in the database and every request with one is refused while the user is
disabled, because key lookup skips disabled owners. Re-enabling the user
(`{"disabled": false}`) brings back every key that has not expired. A disabled
user signing in again through Google, Okta, IAP or oauth2-proxy gets 403
`account disabled`.
`DELETE /api/users/{id}` removes the user with their sessions and API keys;
prefer disabling, because audit rows refer to users by id. Add the disable step
to your offboarding runbook (or script it from IdP events), and lower
`API_KEY_MAX_LIFETIME_DAYS` to shorten the window a forgotten key stays usable.

### A leaked API key

API keys are managed by their owner only. `GET /api/keys` lists the caller's
own keys and `DELETE /api/keys/{id}` revokes only a key the caller owns (an
`apikey.revoke` row); neither has an admin variant, so an admin can neither
see nor revoke another user's key through the API or UI. Settings → Access → API Keys
is the same per-user view. To respond to a leaked key:

1. If the owner is available, they revoke it from a signed-in session
   (Settings → Access → API Keys, or `DELETE /api/keys/{id}`). A key cannot revoke a
   key.
2. If not, an operator with the database and `GRAPH_SECRET_KEY` can act as
   the owner: `graph user token --email <owner>` (enabled owners only) mints
   a session, sent as `Authorization: Bearer <token>`, that can list the
   owner's keys with `GET /api/keys` and revoke just the leaked one with
   `DELETE /api/keys/{id}`. The revoke is an `apikey.revoke` row with the
   owner as actor, next to the `auth.token_issue` row for the token. Then a
   different admin, from their own signed-in session, ends the token with
   `POST /api/users/{id}/revoke-sessions`, which ends all the owner's
   sessions; nobody can call it on themselves, and the token cannot end
   itself (see [`graph user token`](#graph-user-token)).
3. Otherwise an admin disables the owner (above). That stops the leaked key and
   all the owner's other keys and sessions at once, but does not remove the
   key. Re-enabling revives it with the rest, and it works from that moment
   until the owner revokes it, so re-enable only when the owner can revoke it
   straight away. Deleting the user instead removes every key they hold.
4. Review what the key did: audit rows carry `api_key_id` for requests that
   authenticated with an API key ([Audit trail](#audit-trail)).

### MCP OAuth

With `MCP_OAUTH_ISSUER` set, Vulngraph is the OAuth 2.1 authorization server for `POST /api/mcp`
([ADR 106](adr/106-mcp-oauth.md)).

- Clients register themselves (`POST /oauth/register`): public clients only, a printable name (no
  control, bidi, zero-width or private-use character, not blank, no pile of combining marks), redirect URIs https, http on a loopback host,
  or a native app's own scheme in reverse-DNS form (`com.example.app:/cb`) or a known IDE's
  (`cursor`, `vscode`, `vscode-insiders`, `windsurf`, `claude`, `zed`, and any listed in
  `MCP_OAUTH_EXTRA_REDIRECT_SCHEMES`). Any other scheme is refused, as is a dotted one in the `ms-*`,
  `microsoft*`, `x-apple*` or `x-safari*` families, so
  neither a browser scheme (`javascript:`, `data:`, `file:`) nor an operating-system handler (`smb:`,
  `search-ms:`, `ms-msdt:`, `x-safari-https:`, `microsoft-edge:`, `intent:`) can receive a code. At most
  1000 clients (counted under an advisory lock), and 30 registrations, authorizations or token
  requests a minute per address. With both `TRUSTED_PROXY_CIDRS` and `CLIENT_IP_HEADER` set, one
  address (an IPv6 one by its /64) also registers at most 50 clients a day; without both the daily
  cap is off and `serve` warns, since behind an ingress every caller would share the ingress's
  address. `serve` cannot tell a direct deployment from one behind a proxy, so a deployment exposed
  with no proxy also runs without the daily cap; the minute limit and the 1000-client cap still apply. Hosted MCP clients such as
  claude.ai or ChatGPT register from their providers' shared egress addresses, so many people's
  registrations count against one address's minute and day budgets: a busy provider, or someone
  registering through it, can use them up and that provider's new registrations get 429 until the
  budget refills. Registering grants nothing. Grants that can no longer authenticate (revoked, past
  90 days, or with no live code or token) are deleted. A client that never got a grant is deleted a
  day after it registered, however many consents it opens; one that was granted is kept for 120 days
  after its last grant, so it can be approved again under the same client id. A token request from a
  client that is no longer registered gets `invalid_client`, so it registers again. An
  admin lists the registry and removes a client, with every grant and token under it, in Settings →
  MCP (`GET /api/oauth/clients`, `DELETE /api/oauth/clients/{id}`), audited as
  `mcp_oauth.client_delete`.
- `GET /oauth/authorize` requires the registered redirect URI exactly (a loopback one on any port),
  PKCE with `S256` and this server's resource; a bad client or redirect URI is shown on the consent
  page (as a fixed message, never text from the link), never redirected to. The consent is held for 10
  minutes, at most 50 at a time per client (counted under an advisory lock). The page offers read by
  default.
- Only a signed-in person decides a consent (a key, a token or `BYPASS_AUTH`'s admin cannot, and
  `MCP_OAUTH_ISSUER` refuses to start with `BYPASS_AUTH`). The page shows the client's self-chosen
  name and the full redirect URI. Only http on a loopback host is called a program on the person's
  own computer; a native app's scheme gets a warning that whichever app handles it receives the code,
  and a remote host another. The role granted is at most what the
  client asked for and what the person holds, with optional tool and account limits.
- A code lives one minute and is spent once. An access token (`gpo_`) lives an hour; a refresh token
  (`gpr_`) 30 days and rotates on use. A spent code or refresh token presented again revokes the grant
  and every token under it, with a `SECURITY:` warning and an `mcp_oauth.replay_revoked` audit row
  (a failure to look the secret up is logged at error with `SECURITY:`). A grant ends 90 days after it
  was approved however often it is refreshed, and a disabled person's client cannot refresh.
  Only SHA-256 digests are stored.
- A `gpo_` token acts as the approving person at the granted role capped at their current role, with
  the grant's limits, and is refused on every route but `POST /api/mcp`. It stops when the grant is
  revoked (Settings → MCP, `DELETE /api/oauth/grants/{id}`) or the person is disabled. Audit rows
  carry `oauth_grant_id`. Registrations, approvals, denials and revocations are audited as
  `mcp_oauth.*`.
- A 401 on `POST /api/mcp` names the protected resource metadata in `WWW-Authenticate` so a client
  can find the authorization server.

### Agent identities

With `AGENT_FEDERATION_ENABLED=true` an admin can register a workload identity that exchanges
its platform's OIDC token for a `gpa_` access token ([agent access](agent-access.md#sign-in-with-a-workload-identity-instead-of-a-key),
[ADR 100](adr/100-federated-agent-sign-in.md)). Off by default; API keys work either way.

- A `gpa_` token is `gpa_` plus 64 hex characters; only its SHA-256 is stored. It lives at most
  the identity's `max_ttl_seconds` (default 900, at most 3600).
- It acts as an API key to every check: the owner's identity, the identity's scope capped at the
  owner's current role, and every refusal described under [API keys](#api-keys), including the
  session-only routes, proposed-only notes, the suppress limits and the executor's rule that a
  person other than the requester mints the approval. Audit rows for its requests carry
  `api_key_id` (the token's id) and `agent_identity_id`.
- Each request re-checks that the token is unexpired, the identity enabled and the owner not
  disabled. Disabling or deleting an identity ends its tokens at once, and disabling bumps a
  revocation generation, so an exchange already in flight when the identity is disabled (even if it
  is enabled again) is refused: issuing, counting and disabling take one row lock on the identity.
  Disabling or deleting the owner stops or removes the identity (deleting a user deletes their
  identities). **Demoting** the owner does not stop their tokens: it lowers them to the new role,
  because a token never exceeds its owner's current role.
- Registering, enabling, disabling and deleting an identity are session-only, like key
  management: an agent token, even an admin one, cannot register another identity. Listing
  identities is an admin read and works on an admin-scoped key or token.
- The exchange route is unauthenticated and rate limited per client address (60 a minute, shared
  by every workload behind one address). Authentication refusals (unknown or disabled identity,
  bad signature, wrong audience, expired token and the rest) are one 401 with the same body. Other
  statuses exist and are not hidden: 400 for a malformed request body, 429 for the rate limit and when
  the identity already holds 500 unexpired tokens (only a caller whose token already verified reaches
  that, so it reveals nothing the caller does not know), and 500 for an infrastructure failure. Response
  time still differs between an identity that is registered (its issuer's keys are checked) and one that is
  not (refused at once), so an attacker can learn by timing whether an (issuer, subject) is registered.
  The issuer's keys are fetched over https from public addresses only, are cached for at most an hour
  and are never used once they are two hours old, so a key the issuer revoked stops working within that
  bound even while the issuer is unreachable (this applies to the oauth2-proxy ID-token path too). A JWK
  that declares an `alg` is used only for that algorithm, and an EC key only for the ES algorithm of its curve.
  A token whose header carries a `typ` other than `JWT` (or `JOSE`), such as an `at+jwt` access token or a
  `logout+jwt` logout token signed with the same keys, is refused; a token with no `typ` (Kubernetes
  service-account tokens) is accepted.
- Failed exchanges for a registered identity write an `agent_identity.exchange_failed` row, at most 10 per
  identity per minute per `serve` process. Anyone who knows an identity's issuer, audience and subject can send
  it bad tokens, so the rest are logged and counted, and the next row written carries `suppressed_failures`.
  Failures for an identity that does not exist are logged only.
- Revoking: delete or disable the identity (Settings has no page yet; use
  `DELETE /api/agent-identities/{id}` from a session). A workload token stolen from the platform
  can still be exchanged until its own expiry, so remove the identity's trust at the issuer too.

### oauth2-proxy

With `OAUTH2_PROXY=true`, Vulngraph signs in users that an oauth2-proxy in front of
the ingress (nginx `auth-url`) authenticated. `X-Auth-Request-Email` by itself
is just text that anything reaching the pod can set; before these checks,
naming an existing admin's address was enough to get an admin session. `serve`
refuses to start with `OAUTH2_PROXY=true` and neither check below configured,
and a request that fails them gets 401 and a `SECURITY:` log line.

**Network isolation is the control.** Nothing but the ingress controller
should be able to reach `serve`. The Helm chart refuses to render
`config.oauth2Proxy` without `networkPolicy.ingressNamespace`, which limits
serve's port to the ingress controller and the node CIDRs. Without Helm
(compose, a published port), keep `ADDR` off every network except the proxy's.

**Preferred: verify the ID token** (`OAUTH2_PROXY_OIDC_ISSUER`,
`OAUTH2_PROXY_OIDC_AUDIENCE`; Helm `config.oauth2ProxyOidcIssuer` /
`oauth2ProxyOidcAudience`). Run oauth2-proxy with `--set-authorization-header`
(it adds `Authorization: Bearer <id_token>` to the `/oauth2/auth` response) and
list `Authorization` in `nginx.ingress.kubernetes.io/auth-response-headers`.
Vulngraph verifies the token's signature against the issuer's published keys
(discovery → `jwks_uri`, fetched over https; plain http is accepted only for a
loopback host, and the same rule applies to the `jwks_uri` discovery names and
to every redirect), the issuer (compared exactly as configured, trailing slash
included), the audience (oauth2-proxy's client id), `azp` when present or when
there are several audiences, and expiry, with 30 seconds of clock-skew leeway.
Email, `sub` and `groups` then come **only** from the token;
`X-Auth-Request-Email` and `X-Auth-Request-Groups` are ignored, and the account
is bound to (issuer, `sub`) like a Google or Okta sign-in. A caller can at most
present its own token, so this holds even if something reaches the pod around
the proxy.

- **`email_verified` must be `true`.** The first token sign-in of an account
  that is not yet bound (every account created before this mode, e.g. through
  the shared-secret path) matches it by the token's email, so an IdP that lets
  users choose an unverified address (Azure AD's "nOAuth") would hand over that
  account, admins included. For an IdP that never sends the claim,
  `OAUTH2_PROXY_OIDC_ALLOW_UNVERIFIED_EMAIL=true` accepts a token **without**
  it (an explicit `false` is always refused); use it only if the IdP does not
  let users set their email. Every such first binding of an existing account is
  logged as `SECURITY: existing account bound to an SSO identity by email`,
  with the account's id, email and role: review those lines after enabling the
  mode.
- **Google tokens must carry an allowed `hd`.** With the issuer
  `https://accounts.google.com` and `OAUTH2_PROXY_ALLOWED_DOMAINS` set, the
  token's `hd` claim (the Workspace domain that manages the account) must name
  an allowed domain, as on the direct Google sign-in. A consumer Google account
  registered on a company address carries no `hd` and is refused.
- **Use a dedicated oauth2-proxy instance and OAuth client id for Vulngraph.** The
  audience check only proves the token was issued to that client id. If other
  applications share it, an ID token one of them received (and may log or
  forward) is accepted by Vulngraph too.
- **Sessions.** The token is needed only to start a Vulngraph session. On later
  requests that carry both a session cookie and a token, Vulngraph keeps the
  session when the token is the session's bound identity, keeps it when the
  token fails to verify (for instance it expired before oauth2-proxy refreshed
  it), and ends it and signs in from the token when the token is a different
  person's (someone else signed in to the proxy in the same browser). A session
  that no longer authenticates falls back to the token. Set oauth2-proxy's
  `--cookie-refresh` below the ID token lifetime so a new sign-in never
  receives an expired token.
- **CSRF.** Because the proxy adds the token to every request it forwards,
  including one a cross-site page forged in a signed-in browser, Vulngraph never
  treats a JWT-shaped `Authorization` header as proof the request came from a
  script: cross-origin and `application/json` checks still apply to it. Run
  oauth2-proxy with `--cookie-samesite=strict` as well, so the browser does not
  attach the proxy's own cookie to a cross-site request in the first place.

**Shared secret: defence in depth** (`OAUTH2_PROXY_SHARED_SECRET`, at least 32
characters, compared in constant time; Helm `secret.oauth2ProxySharedSecret`).
When set, every proxy request must carry it in `X-Graph-Proxy-Secret`. It is
one bearer credential for every identity: anyone who reads it and can reach
`serve` can sign in as anyone, so on its own it is only as strong as the
network isolation. In particular, do **not** inject it with oauth2-proxy
`injectResponseHeaders` on a publicly routed oauth2-proxy: `/oauth2/auth`
returns the injected headers to any signed-in user who calls it. If you use the
secret:

- point `auth-url` at the in-cluster oauth2-proxy Service
  (`http://oauth2-proxy.<ns>.svc.cluster.local/oauth2/auth`) and route only
  `/oauth2/start`, `/oauth2/callback` and `/oauth2/sign_in` publicly, never
  `/oauth2/auth`; or
- have the ingress add it to the upstream request
  (`proxy_set_header X-Graph-Proxy-Secret ...`) instead of the auth response.

In shared-secret-only mode, `X-Auth-Request-Groups` is ignored unless
`OAUTH2_PROXY_TRUST_GROUPS=true`. ingress-nginx overwrites only the headers
listed in `auth-response-headers`, so an unlisted groups header is whatever the
client sent; with `OIDC_ADMIN_GROUPS` set that would let any proxied user grant
itself admin. Set the flag only when `X-Auth-Request-Groups` is in that list.

### IAP

The IAP assertion is checked for signature (Google's IAP key set), audience
(`IAP_AUDIENCE`), expiry, and issuer `https://cloud.google.com/iap`. The account
is bound to the assertion's (issuer, `sub`) on its first IAP sign-in, as Google
and Okta sign-ins bind theirs: a later assertion with the same email and a
different subject (a recycled address, another Google identity) is refused with
403. An account bound to a Google or Okta identity cannot sign in through IAP.

### Client address

`CLIENT_IP_HEADER` (e.g. `X-Forwarded-For`) is honoured only when the TCP peer
is in `TRUSTED_PROXY_CIDRS`; with no trusted ranges the header is ignored and
the peer address is used. Otherwise a caller that reached `serve` without going
through the proxy could choose the address that keys its own login rate limit
and the executor's `approver_same_ip` flag. Set `TRUSTED_PROXY_CIDRS` to your
ingress controller's addresses (pod or node range).

Vulngraph uses the header's **rightmost** entry, the one the nearest proxy
appended, and strips only that one hop. Behind more than one proxy (CDN → load
balancer → ingress) the rightmost entry is the hop in front of the ingress,
not the client. Have the outermost proxy you trust set the client address and
the inner ones pass it on unchanged (for ingress-nginx: `use-forwarded-headers`
with `proxy-real-ip-cidr` set to the outer proxy's range and
`compute-full-forwarded-for` off, so the header it forwards is the resolved
client address).

### API keys

A key is `gph_` followed by 64 hex characters (32 random bytes) and is shown
once, at creation. The `api_keys` row holds the hex SHA-256 of the full key
(`key_hash`), its first 16 characters (`lookup_id`, the indexed column a
presented key is found by) and its first 8 (`prefix`, the UI label). The
plaintext is never stored. A presented key is looked up by `lookup_id`, its
SHA-256 is compared with `key_hash` in constant time
(`subtle.ConstantTimeCompare`), and it is refused past its expiry (capped at
`API_KEY_MAX_LIFETIME_DAYS`) or while its owner is disabled. The digest is unkeyed and unsalted, the same as session
tokens: 256 random bits cannot be brute-forced from a digest, so a password
hash such as bcrypt would cost every request CPU and add nothing.
`last_used_at` is rewritten only when it is a minute or more old, so it is
accurate to a minute.

An API key acts as its owner with the key's scope (capped at the owner's
current role). The `inventory` scope is narrower than `read`: only an admin can
create one, it is refused on every route but the two package-inventory routes and
the one MCP tool, and it stops working if its owner is no longer an admin
([bring your own agent](iam/byoa-inventory.md)). The `runtime_events` scope is the same shape: only an
admin can create one, it is refused on every route but `POST /api/runtime-events/{cluster}` (so it
reads nothing, including the runtime-event read routes), and it stops working if its owner is no
longer an admin ([runtime events](runtime-events.md)). A read, write or admin key (and an agent
identity) can also be limited to some MCP tools and some cloud accounts
([ADR 105](adr/105-agent-tool-and-account-limits.md)). A limited key is refused on every route but
`POST /api/mcp`, with a `SECURITY: limited credential refused outside the MCP endpoint` warning log;
there, tools outside its list are hidden and refused, and with an account limit only the tools that
honour it are open, the graph engine hides other accounts' nodes from Cypher, and the worker refuses a
graph RPC whose account header is empty or malformed. The `runtime_events` scope's refusals are audited only where the
runtime-events service makes them, and rate-bounded ([what is recorded](#what-is-recorded)). An admin key may be held by an agent, so these routes take a
signed-in session and answer 403 to a key, whatever its scope, before the
request body is read; each refusal is an `auth.api_key_refused` row naming the
key and the route:

- `POST /api/keys` and `DELETE /api/keys/{id}`. Otherwise a leaked read-only
  key could mint fresh keys that survive its revocation, or revoke its owner's
  admin keys.
- `POST /api/users`, `PATCH`/`DELETE /api/users/{id}` and
  `POST /api/users/{id}/revoke-sessions`, so a leaked admin key cannot create
  or promote an account that keeps access after the key is revoked.
- `PUT /api/connectors/{id}/mode`, `POST /api/connectors/{id}/purge` and
  `DELETE /api/connectors/{id}`: a key cannot make a connector `read_write`,
  or destroy a connector's assets, findings and edges.
  `POST /api/connectors` itself is open to an admin key, so an agent can register a connector: it starts
  `read_only`, the create is a `connector.create` audit row naming the key, and the worker can only assume roles
  its own cloud identity is allowed to assume.
- `PUT /api/connectors/{id}/disk-scan`: a key cannot opt a connector into reading, or creating
  snapshots of, VM disks.
- `PUT /api/connectors/{id}/environment`: a key cannot declare a production account
  non-production, which would lift production caution from its assets.
- `PUT /api/connectors/{id}/eks-discovery`: a key cannot enable or change EKS cluster
  discovery or private API-endpoint CIDR allowlists on an AWS connector.
- `PUT /api/policy`: a key cannot loosen the approval policy.
- `PUT /api/settings/ownership`: a key cannot change the owner tag keys or the owner alias groups,
  which rename the owner every finding is routed and alerted to.
- `POST /api/alerts/channels`, `PUT`/`DELETE /api/alerts/channels/{id}`: a key
  cannot mute alerting (disable, narrow or delete a channel) or register an
  endpoint, such as a webhook URL, that keeps receiving alerts after the key is
  revoked. Sending a test message (`POST /api/alerts/channels/{id}/test`) stays
  open to an admin key: it changes nothing.
- `POST /api/notes/{id}/confirm`, `DELETE /api/notes/{id}` and `GET /api/notes/gaps`: a key cannot
  vouch for a note or remove one a person wrote, or read which credentials looked where. A note a key adds is stored
  as proposed ([Notes](notes.md)).
- `GET /api/notes/context-repos` and `PUT /api/notes/context-repos`: a key cannot stop the sync reading a repo's
  context file (which retires its claims), or turn it back on.
- `GET /api/notes/export` and `POST /api/notes/import`: a key cannot read every declared claim as one
  document, or queue a batch of claims for review. An import only proposes; each claim is accepted
  one by one by another admin ([Notes](notes.md#export-and-import)).
- `POST /api/skills/preview`, `POST /api/skills`, `PATCH /api/skills/{name}` and
  `DELETE /api/skills/{name}`: a key cannot install, update, enable or delete an investigation
  skill that agents then follow ([Agent skills](skills.md)).
- `POST /api/agent/proposals/{id}/decision` and `POST /api/agent/work-items/{id}/cancel`: a key
  cannot approve, deny or send back an agent's proposal, or withdraw work handed to agents. Nobody
  decides a proposal their own key or agent identity made, and an approval is carried out only
  through the executor's checks ([agent access](agent-access.md#proposals-and-the-agent-queue)).
- `GET /api/oauth/requests/{id}`, `POST /api/oauth/requests/{id}/approve`,
  `POST /api/oauth/requests/{id}/deny`, `GET /api/oauth/grants`, `DELETE /api/oauth/grants/{id}`,
  `GET /api/oauth/clients` and `DELETE /api/oauth/clients/{id}`: a key or token cannot approve an MCP
  client, so a client can never mint another, nor manage the client registry
  ([MCP OAuth](#mcp-oauth)).
- `POST /api/assets/{id}/runtime-events/expected/confirm` and
  `DELETE /api/assets/{id}/runtime-events/expected`: a key cannot vouch for an expected
  mark or remove one a person set. A mark a key sets is stored as proposed, for at most 30 days, and
  cannot replace a person's mark that has not lapsed. A key may only propose a rule that has events
  on the asset and may not mark a pod that belongs to a workload; an asset holds at most 200 marks.
  A person's confirm, dismiss or clear names the revision of the mark they read and is refused with
  409 if an agent replaced it since ([runtime events](runtime-events.md#marking-a-signal-as-expected)).
- `POST /api/compliance/exceptions` and `DELETE /api/compliance/exceptions`: a key cannot mark a
  resource intentionally out of a compliance control's requirement, which makes the control stop
  failing on it, or revoke a mark a person made ([capabilities](capabilities.md#posture-checks-and-ciem)).
- `POST /api/decisions/{id}/execution/run` and
  `POST /api/decisions/{id}/execution/mark-failed`: a key cannot run a
  decision's fix, confirm a fix another admin requested, or attest that a
  stalled run's resource was checked. A request parked for a second admin
  is confirmed only by a signed-in person ([ADR 087](adr/087-no-autonomous-remediation.md#second-admin-is-a-signed-in-person)).
  The executor refuses a key on both as well (`executor.refused`).
- `POST /api/queue/resolve` (below).

Suppressions and manual resolves on a key get the rules MCP
`suppress_finding` applies (one shared check): `POST /api/findings/{id}/suppress`,
`POST /api/suppressions/bulk`, `POST /api/findings/{id}/suppress/review` and
`POST /api/findings/{id}/resolve` refuse, with 403, a finding that is critical,
must-fix, in the page or high band, or not yet scored; a finding that does not
exist is a 404 and one that cannot be read fails the request, so nothing is
written unchecked. A key's suppression or renewal may expire at most 30 days
out (400 beyond). A bulk request is refused whole if any finding fails.
Refusals are audited (`suppress.refused`, `finding.resolve_refused`). From a
session the same routes keep their normal limits (any finding, up to 365
days).

Other admin writes stay open to an admin key, audited where the
[audit trail](#what-is-recorded) says so: connector sync and
connection test; alert channel test messages; saved queries; intel domains and phishing
triage; unsuppressing; decision refinement. Give agents read-scoped keys
unless they need one of these.

Queue verdicts (`POST /api/queue/resolve`) take a session too: an API key
gets 403 before the request body is read, so a key an agent holds cannot
approve or deny. A verdict comes from a signed-in admin or from a confirmed
email link, and the links cannot approve isolate or destroy or deny an urgent
finding. Vulngraph runs nothing on a verdict (its executor never reads one;
a fix still goes through the executor's grant rules below), but a verdict is
not inert. A denial records a negative memory outcome, which lowers
confidence for that action class on that asset type,
and a pattern verdict for its check, action class and resource type. Once
every action class for a check and resource type is denied, later non-urgent
findings of that pattern are suppressed for up to 90 days (urgent ones still
go to a person, with the denial noted). An approval records an approved pattern
verdict, which the reasoner sees as a note on later findings of that pattern,
and fires the approval notifiers: the signed approval webhook (see
[Approval webhook](#approval-webhook)) and an approval alert to the alert
channels that route approvals.

### Email approval links

With `SMTP_HOST` set on the worker, each decision parked for approval is
emailed to `SMTP_TO` with an approve link and a deny link. Each link is a
bearer credential: whoever holds the URL can use it without signing in, and
the verdict is recorded with the actor `email-link:<SMTP_TO>`, not the person
who clicked.

- **48 hours.** A link expires 48 hours after the email is built.
- **Single use.** The approve and deny links of one email share a nonce,
  spent in Postgres on the first confirmed use, so once either link is used
  both are refused on every replica.
- **Bound to the decision set.** The token signs the exact finding ids, the
  context fingerprint each was decided under, the action class and the
  verdict. A link whose decisions are no longer pending, or whose context
  changed, is refused; it cannot act on any other finding.
- **Limited.** An approve link is only sent for the `observe`, `remediate` and
  `modify` classes, never `isolate` or `destroy`. A deny link is refused for a
  finding that is `must_fix`, in the page or high band, not yet scored, or
  cannot be read.
- **What a confirmed link does.** Exactly what the same verdict from the queue
  does, with the actor `email-link:<SMTP_TO>`: it records the verdict on the
  signed decisions (they leave the queue) and a `governor_verdict` row per
  finding. An approval also records an approved pattern verdict (a note the
  reasoner sees on later findings of the pattern) and fires the approval
  webhook and approval alerts; a denial records the negative memory outcome
  and pattern verdict described under API keys. Vulngraph runs no fix on it:
  the executor never reads a verdict, and a fix runs only through the
  executor, from a signed-in session or on an API key holding a grant a
  different admin minted from one. A receiver of the approval webhook that
  acts on approvals is not bound by that (see
  [Approval webhook](#approval-webhook)).
- **GET never acts.** Opening a link (GET or HEAD, any number of times) only
  renders a confirmation page whose button POSTs the same URL. Only that POST
  records the verdict and spends the link, so a mail gateway or link scanner
  that fetches the URL records nothing.

Caveats. A mail-security product that opens links in a headless browser and
submits the forms it finds would confirm the verdict as if the recipient had.
An approval fires the approval webhook; a denial can suppress later non-urgent
findings of the same pattern for up to 90 days (see API keys). Forwarding the
email forwards the credential. Send approval mail to a mailbox whose gateway
does not submit forms, or exempt `APPROVAL_BASE_URL` from link detonation.
URL rewriting alone is harmless: the token travels in the path and still needs
the POST.

To turn the links off, leave `SMTP_HOST` unset on the worker (no approval
email is sent) and `APPROVAL_TOKEN_SECRET` unset on serve (the link routes
answer 503, so links already sent stop working). Changing
`APPROVAL_TOKEN_SECRET` invalidates every link already sent.

### Approval webhook

`APPROVAL_WEBHOOK_URL` receives a signed POST (`event_type`
`decision_approved`) for every approved queue cluster, of any action class,
`isolate` and `destroy` included. The payload carries `action_class`,
`approved_by` (an admin's email, or `email-link:<SMTP_TO>` for a link
approval of `observe`, `remediate` or `modify`), the finding ids and the risk
context. It is one approval: none of the executor's controls apply to it. No
second admin is asked for any class, there is no grant, grant expiry,
approver account-age floor or `approver_same_ip` flag, and no intent row is
written before anything acts. If the receiver only opens a ticket, that is
fine. If it changes infrastructure, it is an executor outside Vulngraph and
outside [ADR 087](adr/087-no-autonomous-remediation.md)'s guarantees, and it
must apply its own rules: at least, require a second person for
`isolate` and `destroy`, and treat an `email-link:` approver as a mailbox,
not a person. To keep every mutation inside Vulngraph's rules, leave
`APPROVAL_WEBHOOK_URL` unset, or point it at a ticketing system only, and
run fixes through the executor.

### `graph user token`

`graph user token --email <user>` prints a session token for that user with
no password or TOTP step. It is a full session, valid for 7 days, not an API
key: Vulngraph cannot tell it from the user signing in, so it counts as a
person for the executor's rules. It runs non-destructive actions with no
grant, mints two-person grants, and manages users and keys, all of which an
API key is refused. Minting one needs the database and `GRAPH_SECRET_KEY`, the
same trust as `graph user create`. Use it for bootstrap, hand it only to
tooling you would let act as that person, and give agents and standing CI
jobs an API key instead. To end it, a different admin calls
`POST /api/users/{id}/revoke-sessions` from their own signed-in session
(nobody can call it on themselves).
Every token minted is an `auth.token_issue` row in `audit_events` (actor
`cli`), so the command needs ClickHouse as well as Postgres.

### Admin MFA

Vulngraph's only local second factor is TOTP, enrolled with
`graph user totp --email <user>`. Running it again replaces the seed (each run
is an `auth.totp_enroll` row, `replaced: true` for a reset), and
`graph user totp --email <user> --remove` clears it for a user who lost the
authenticator (an `auth.totp_remove` row; an error if none is enrolled). TOTP
is checked only on password sign-in (`POST /api/auth/login`). Google, Okta, IAP and oauth2-proxy sign-ins never ask for it, and Vulngraph
does not read the IdP's `amr`/`acr` claims, so for them MFA is whatever the
IdP enforces. A forgotten password is reset with
`graph user password --email <user>`, which prints a new generated password
once and ends that user's sessions (an `auth.password_reset` row with
`sessions_revoked`). Both commands need the database and ClickHouse, the same
trust as `graph user create`; `graph user password` and `graph user totp --remove`
do not need the TOTP seed to decrypt, so they work when `GRAPH_SECRET_KEY` is
wrong or replaced (a valid key must still be set), but the user cannot sign in
with an unopenable seed until `--remove` is run. `graph user list` shows who has 2FA on.

Sessions end on a password reset, a disable, and a promotion to admin under `REQUIRE_ADMIN_TOTP`; a role demotion and a TOTP enrolment or removal do not end them. A password reset also bumps the user's `authority_version`, which invalidates their pending executor approvals and codefix tags.
So a password reset ends the user's sessions but not
their API keys, MCP OAuth tokens or agent identities (revoke or delete those
separately for a suspected compromise), and removing TOTP ends none, on purpose:
existing sessions were opened with the stronger factor. For a lost or stolen
device also run `graph user password`. A reset on an SSO-provisioned account
gives it a working password, which matters when password login is on, and on a
disabled account it succeeds and leaves the account disabled.

The password form shows its authenticator code field only when TOTP can matter
on the deployment: `REQUIRE_ADMIN_TOTP=true`, or at least one account has TOTP
enrolled (disabled and IdP-bound accounts count: a bound account keeps its
password, and a disabled one can be re-enabled). `GET /api/auth/providers` carries
that as `totp_possible` on the `password` entry; the answer is cached for 30
seconds, and a failed lookup shows the field. The flag is one answer for the
whole deployment, so it confirms nothing about any email, password or
enrolment, but anyone can read that the deployment uses 2FA somewhere. That is
a weaker guarantee than hiding the field per account. The login request is
unchanged: the code still travels with the password, and a missing or wrong
code is the same 401 as a wrong password.

By default TOTP is optional. `REQUIRE_ADMIN_TOTP=true` on serve (`true` or
`false`, case-insensitive; any other value stops serve at startup; Helm:
`config.requireAdminTotp: true`, Docker Compose: `app.env`) makes it mandatory for
admins on the password path:

- an admin with no TOTP enrolled is refused password sign-in with the same 401
  as a wrong password, and serve logs a `SECURITY:` warning with the user id.
  Enroll with `graph user totp` first;
- promoting a user to admin ends that user's sessions (recorded as
  `sessions_revoked` on the `auth.user_role_change` row), so the new admin
  signs in again under the rule.

Executor approvals, grants and Approve & run need an admin session, so with
the switch on, every admin session opened by password carried a TOTP code. The
switch does not reach:

- sessions opened before it was turned on: end them with
  `POST /api/users/{id}/revoke-sessions`, or they last their 7 days;
- `graph user token`, which mints a session with no password or TOTP step
  (it needs the database and `GRAPH_SECRET_KEY`);
- SSO sessions, whose second factor is the IdP's;
- API keys, which carry no second factor. They cannot mint grants, run or
  confirm a decision's fix, resolve the queue, manage users and keys, create
  a connector, change its mode, purge or delete it, or change the approval
  policy (see API keys).

To enforce MFA for every admin, enforce it where people sign in:

- **oauth2-proxy or IAP in front.** Require MFA in the IdP behind the proxy
  (for example an Okta authentication policy on the oauth2-proxy app that
  demands a possession factor, or Google Workspace 2-Step Verification
  enforcement for the users IAP admits). Password login then answers 404
  unless `PASSWORD_LOGIN_BREAK_GLASS=true`. If you keep break-glass, also set
  `REQUIRE_ADMIN_TOTP=true` so admins need TOTP. It does not cover analysts or
  viewers: any of them with a password you know signs in with no second
  factor.
- **Google or Okta sign-in without a proxy.** Require MFA for the Vulngraph
  app in the IdP. Password login stays available next to SSO, so either set
  `REQUIRE_ADMIN_TOTP=true` or create no admin with a password you know:
  accounts SSO provisions have a random password nobody holds.
- **Password only.** Set `REQUIRE_ADMIN_TOTP=true`.

Local admin TOTP stays optional when you enforce MFA at the IdP and keep
password login closed.

### External scanning retired

Nuclei execution, scan profiles, template APIs and the generic scan-import API
are removed. Historical findings and audit records are preserved. Migration 7
disables old profiles and cancels unfinished external-scan jobs; disk jobs are
unaffected. See [ADR 097](adr/097-retire-external-scanning.md).

## Put a TLS-terminating proxy in front

`serve` speaks plain HTTP on `ADDR` (default `:8080`). Run it behind a reverse
proxy or ingress that terminates TLS, and do not publish `ADDR` directly.

- Cookies are `Secure` by default. They are never downgraded based on
  `X-Forwarded-Proto`, which a client can set when nothing overwrites it.
- `GOOGLE_REDIRECT_URL` / `OKTA_REDIRECT_URL` are required with their client
  id: `serve` refuses to start without them. Only `OAUTH_REDIRECT_FROM_HOST=true`
  (local dev, logs a `SECURITY:` warning) builds an unset one from the
  request's `Host` and `X-Forwarded-Proto`, which a client controls. The Helm
  chart never sets it: `sso.google.redirectUrl` / `sso.okta.redirectUrl` are
  required with their `clientId` and must be absolute http(s) URLs with a
  host; the chart fails to render otherwise.
- The dev `docker-compose.yml` publishes Postgres and ClickHouse on
  `127.0.0.1` only. Its `graph`/`graph` credentials are for local use; never
  reuse them.

## Connectors and remediation

- Connectors start `read_only`. The executor rejects every action on a
  `read_only` connector before it makes any cloud API call. Upgrade a
  connector to `read_write` only when it needs to remediate, and give its
  IAM role only the write permissions those actions need.
- Remediation requires approval. Every action needs an admin's explicit
  request. Destructive executor actions also need an approval grant from a
  second admin (two-person control), whether they come from the UI,
  `POST /api/executor/*` or the MCP `execute_action` tool. An action is
  destructive when it destroys state that nothing in the request or its audit
  row can restore, or when it undoes a containment. That is `ec2_stop` (the
  instance's memory, instance-store data and auto-assigned public IP are lost),
  `iam_key_disable` with `delete_key=true`, `gcp_firewall_remove` and
  `azure_nsg_rule_remove` (the key or rule is deleted and its definition is not
  in the request), and `ec2_start` (it can bring back a host that was stopped
  to contain it). The test is not whether an action can cause an outage.
  `sg_rule_remove` can cut a public load balancer's world ingress,
  `iam_key_disable` and `gcp_sa_key_disable` can break a job that uses the key,
  and `s3_block_public` can break a public website. Each of these is undone
  exactly from its request and audit row: the revoked rule is re-added from
  its five parameters (its free-text description is not kept), the key is set
  active again, and `s3_block_public` reads the bucket's earlier bucket-level
  block first and records it in the audit row, so the undo re-applies it (or
  deletes the block when there was none). If it cannot read the earlier block
  it changes nothing. These are the routine remediations, so one admin can
  run them. To bound that, keep the execution principal's IAM to the
  actions and resources you want remediated, and keep connectors `read_only`
  unless they need to remediate.
  A GCP or Azure action runs only in its connector's own project or
  subscription, even when the execution principal can reach further: a
  `project` or `subscription_id` that differs from the connector's is refused
  (400), and so is a `gcp_sa_key_disable` key name in another project or on a
  service account other than the one requested.
  Every execution is audited: an intent row is written before the cloud call
  (if it cannot be written the call is refused) and a result row after it.
  Rows carry the acting user's id (`actor_user_id`), not only a display name.
- Limits of the two-person rule. It compares user ids, so it stops one
  account approving its own change, but not one person holding two admin
  accounts. Mitigations: the approving account must have been an admin for at
  least `EXECUTOR_APPROVER_MIN_ACCOUNT_AGE` (default `24h`), counted from the
  later of its creation and the moment its role last became admin
  (`users.admin_since`), so neither a freshly created second account nor an old
  account that was just promoted can approve at once. An admin who existed
  before `admin_since` was recorded (migration `00006`) has no promotion time
  and counts from creation, so an upgrade locks no one out; the next promotion
  or re-creation records one. One person who creates or promotes a second
  admin account and waits out the floor still defeats the rule; and when approver and
  executor reach Vulngraph from the same peer address the execution's audit rows
  carry `approver_same_ip: true`. The address is the TCP peer unless
  `CLIENT_IP_HEADER` and `TRUSTED_PROXY_CIDRS` are set (see Client address);
  behind a proxy without them every request shares the proxy's address and
  the flag means nothing. Which admin created or promoted an account is
  recorded (`auth.user_create`, `auth.user_role_change`), but the rule does not
  check "created by the executor". Review those rows, and keep the admin role
  to a few people.
- MCP executions always need a grant. An LLM client with an admin API key
  reads attacker-influenceable data (finding titles, resource names, live
  cloud responses — all returned fenced as untrusted), so `execute_action`
  refuses every real execution, destructive or not, without an
  `approval_token` minted by a different admin (`POST /api/executor/approvals`
  with `"agent": true`). `dry_run` needs no grant. A grant runs one
  execution: it expires after 10 minutes, and its first use is recorded in
  Postgres, so presenting it again is refused on every replica.
- REST executions on an API key get the same rule. An admin key may be held
  by an agent, so `/api/executor/*` and decision approve-and-run refuse every
  real execution on a key without a grant minted by a different admin from a
  signed-in session, and an API key can never mint a grant
  (`POST /api/executor/approvals` and `/api/decisions/{id}/execution/request`
  answer 403 to a key for any action, connector or decision state; a body
  that does not parse, or an approvals body with no `connector_id` or
  `action`, is a 400 first, and mints nothing either). A
  decision is never run on a key (403), whether its fix needs one admin or is
  another admin's live request waiting for a second: both clicks are a
  signed-in session's, and so is releasing a stalled run.
  Each of these refusals is audited as `executor.refused`, with the key
  owner as the actor.
- MCP write tools (`suppress_finding`, `execute_action`) check for the admin
  role on the session. `suppress_finding` caps the expiry at 30 days, records
  the actor as `mcp:<user>`, and refuses critical, must-fix, page/high-band and
  not-yet-scored findings, whatever the MCP client authenticated with. The
  same check applies to REST suppress, bulk suppress, suppression review and
  finding resolve on an API key, and the 30-day cap to the suppressions (see
  API keys), so those findings are suppressed or resolved only from a
  signed-in session. `run_cypher` and `graph_query` are read-only:
  `graphquery.IsReadOnly` rejects CREATE/MERGE/SET/DELETE/REMOVE/LOAD/... in
  the MCP tool, in the explore service (for LLM-generated Cypher) and in
  graphstore (for both the RPC and in-process paths), and the engine's parser has
  no write clauses at all. Raw Cypher has no
  ClickHouse fallback; the ClickHouse BFS fallback only runs parameterised
  SELECTs. Caller Cypher runs on two slots that scheduled
  detections also use, so `POST /api/graph/cypher`, the query-health and DSPM
  routes, `run_cypher` and the structured `POST /api/graph/query` share a per-user budget
  (`CYPHER_RATE_LIMIT_PER_USER`, default 30 a minute; 429 with `Retry-After`).
  There is no queue or per-user concurrency cap, so several users sending slow
  queries can still hold both slots for the engine timeout.

## Datastore users

No graph pod connects as a datastore admin, in the Helm chart and in
`deploy/docker-compose` alike. The bundled datastores come with these users
([the table](../deploy/README.md#datastore-users)):

- Postgres: `graph`, which migrate, serve and the worker connect as. It owns
  the `graph` database (migrate creates the schema and River's job tables as
  it, and River's reindexing needs the owner) but is not a superuser and holds
  none of the `pg_*_server_*` roles, so it cannot run commands on the database
  host (`COPY ... TO PROGRAM`), read server files, or create roles or
  databases. The superuser `postgres` exists for the image's bootstrap, and
  only the Postgres container gets its password.
- ClickHouse: `graph` for serve and the worker, with `SELECT` and `INSERT` on
  the `graph` database, `ALTER DELETE` on `assets`, `graph_edges`,
  `asset_finding_risk` and `asset_risk_publications` (connector purge) and `OPTIMIZE` on five tables; no DDL, no `DROP` or
  `TRUNCATE`, and nothing that rewrites `audit_events`. migrate runs as
  `graph_migrate`, with every right on the `graph` database and none outside
  it, and only the migrate container gets its password. The image's
  passwordless `default` admin is removed, so no user has access management.
- The scanner: `graph_scanner` on both. On Postgres it owns nothing, and
  migrate grants it River's job tables, disk result tables and the connector-mode view after every run
  (`internal/migrate/scanner.go`). Migrate fails while the role holds
  `CREATE` on a schema or the database, a membership in any role,
  `SUPERUSER`, `CREATEROLE` or `REPLICATION`, or a privilege on graph's tables
  through `PUBLIC` or a role. On ClickHouse it reads only `goose_db_version`. Neither touches users,
  sessions, API keys, connectors or `audit_events`.

What is left: on Postgres the app role owns its tables, so it can change any
row and, being the owner, the schema too; on ClickHouse it can insert any row.
Users and API keys are rows, so serve's and the worker's credentials are still
Vulngraph admin ([Credential isolation](#credential-isolation)). The scanner's
users can insert, change or delete River jobs of any kind and write disk
results. Jobs still run with the worker's credentials and integration budget.
Cloud remediation requires a person's approval; disk snapshot creation and
cleanup have the separate explicit standing authorization in ADR 096.
These residual permissions are described under [Credential isolation](#credential-isolation).

External datastores (`postgres.enabled=false` / `clickhouse.enabled=false`)
get whatever users you create; [External
datastores](../deploy/README.md#external-datastores) gives the statements for
the same split.

The root `docker-compose.yml`, the datastores for local development and the
integration tests, keeps one admin user per datastore (`graph`/`graph` on
loopback): the tests delete audit rows and other fixtures as it.

## Encryption key

Vulngraph has one key-encryption key: `GRAPH_SECRET_KEY`, a 32-byte AES key in
the environment of serve and the worker. It seals every connector credential,
alert-channel secret (Slack bot token, webhook URL) and TOTP seed. Each row is
sealed under its own random data key, which the KEK wraps, and both are bound
to the row's id. That means a leaked data key opens one row, and a ciphertext
copied onto another row does not open. It does not protect against a
compromise of the KEK: whoever holds `GRAPH_SECRET_KEY` and the database (a
pod, its environment, a backup with the env file) opens every row. There is
no KMS or HSM integration, so unwrapping is not an IAM-authorized or
separately audited call.

The same key is also the root of other secrets, through one-way, domain-
separated derivations: the second-admin grant signing key (HKDF) and the Helm
chart's graph RPC secret (`sha256("graph-engine-rpc|" + key)`, unless you set
`secret.graphRpcSecret`). A leaked derived secret does not reveal the
key, but rotating the key changes them all.

Rotation: set the new key as `GRAPH_SECRET_KEY` and the old one in
`GRAPH_RETIRED_SECRET_KEYS` (trusted for reads only), restart serve and the
worker, run `graph keys rewrap` to re-seal every row under the new key, then
clear `GRAPH_RETIRED_SECRET_KEYS` and restart again. The steps are in
[deploy/README.md](../deploy/README.md#rotating-graph_secret_key). Rotation
re-seals the stored data; it does not revoke anything already read with the
old key, so after a suspected compromise rotate the credentials themselves as
well (see the last mitigation below).

## Credential isolation

Application approval checks do not protect against arbitrary code execution in
serve or the worker. Both hold `GRAPH_SECRET_KEY`, application database users
and configured integration secrets. A compromised process can decrypt connector
credentials, forge application identities, spend LLM budget and bypass approval
checks using its cloud permissions. Authority-version checks prevent stale
approvals after ordinary account changes; they do not defend against a database
owner or a compromised process that holds those credentials.

The optional disk reader is separated from those credentials:

| Capability | serve / worker | isolated disk reader |
|---|---|---|
| Application database users | yes | no: restricted `graph_scanner` users |
| Master encryption key, LLM key, webhook signing keys | yes | no |
| Cloud workload identity | when configured | no |
| Kubernetes API token | worker only | no |
| Graph RPC secret | yes | no |
| Disk-job envelope key | when disk scanning is enabled | yes |
| Chart-wide extra environment | yes | no |

The disk reader can read and update disk-scan results and the connector-mode
view in Postgres. Its ClickHouse user can only read the migration ledger.
It also has River job and leadership permissions: a compromise can change jobs
of other kinds and cause the worker to perform its normal reads, analysis and
notifications. The queue is therefore a remaining trust boundary. Disk jobs
carry sealed credentials bound to a run with an envelope expiry. AWS sessions
are short-lived; Azure may include the configured disk-scan client secret,
whose lifetime is not shortened by the envelope. Snapshot creation and cleanup
use the explicit standing authorization described in [ADR 096](adr/096-opt-in-vm-disk-scanning.md). Do not put
other secrets or workload identities on the scanner service account.

Serve and the worker share application database access. This includes users,
API keys and connectors, so their database credentials remain powerful even
without datastore-superuser privileges. On GCP execution uses the configured
service account through ambient identity; on Azure the execution secret is
stored in the connector config. Restrict these execution identities to the
accounts and operations that require them.

Mitigations, in order of value:

1. **Keep disk reading isolated when enabling it.** `config.diskScanEnabled`
   is off by default. When enabled, keep `scanner.enabled: true` and its
   restricted database users. Block the node metadata endpoint for that pod.
   Compose runs opted-in disk reads on the worker, so it has a weaker boundary.
2. **Pin the hub's Pod Identity trust** (EKS Pod Identity, the default
   `TrustType`). `graph-hub-role.yaml` accepts sessions only from
   `PodNamespace` and `PodServiceAccount` (default `graph`/`graph`), and from
   `EKSClusterArn` when you set it, so an association made for any other
   ServiceAccount, the scanner's included, cannot obtain the hub. IRSA pins the
   subject the same way through `ServiceAccount`. This is graph's own
   identity: in the clusters graph scans, Pod Identity associations are not
   collected ([Known limitations](known-limitations.md)).
3. **Hold the execution path to serve** (EKS Pod Identity only). Set the
   chart's `serviceAccount.serveName` (for example `graph-serve`), add a pod
   identity association for it to the hub role, and deploy
   `graph-hub-role.yaml` and every `graph-execution-role.yaml` with
   `ExecutorServiceAccount=graph-serve`. The hub then lets only sessions tagged
   with that ServiceAccount assume the execution role, and the execution role's
   own trust requires the same tag, so the worker keeps read access and loses
   the write path (the scanner has no cloud identity at all). Setting
   `serveName` without `ExecutorServiceAccount` makes the hub trust refuse
   serve, which then has no cloud identity (connector Test and Approve & run
   fail; live reads keep working, since the worker makes them). serve itself still holds the write path: this narrows
   who can bypass the approval rules, it does not remove the bypass. IRSA,
   `aws.enabled` web identity and `TrustType=principal` cannot do this; there
   serve and the worker share one identity.
4. **Deploy execution roles only where you need Approve & run**, and keep the
   other connectors `read_only`. An account without `GraphExecute` has no write
   path to bypass.
5. **Alert on the bypass.** In CloudTrail, every `AssumeRole` of the execution
   role (`GraphExecute`) should line up with an `executor.execute_intent` row
   in `audit_events` written just before it. Alert on any that does not, and on
   any `AssumeRole` of the hub role from a session whose
   `kubernetes-service-account` tag is not one of graph's.
6. **Keep the datastore users and the NetworkPolicy the chart sets up**
   ([Datastore users](#datastore-users), [Network policy](#network-policy)),
   give external datastores the same split (scanner users included), and
   block the cloud metadata endpoint for the scanner pod. The app users still
   let a compromised serve or worker pod write any row, users and API keys
   included; they rule out `COPY ... TO PROGRAM`, ClickHouse DDL and rewriting
   `audit_events`.
7. **After a suspected pod compromise**, rotate `GRAPH_SECRET_KEY`
   (`graph keys rewrap`, deploy/README.md), every connector credential it
   sealed, the connector ExternalIds, and the database passwords.

## Audit trail

`audit_events` (ClickHouse, plain `MergeTree`, `TTL ts + INTERVAL 7 YEAR`) is
append-only from the application's side: every Vulngraph write path inserts
rows and none updates or deletes them. Rows leave the table only through that
7-year TTL. serve and the worker connect as the ClickHouse user `graph`,
which can insert and read `audit_events` but not alter, delete, drop or
truncate it, and the scanner as `graph_scanner`, which cannot touch it at all
([Datastore users](#datastore-users)), so a compromised app pod can add rows
but not remove them. It is still not tamper-proof: migrate's `graph_migrate`
(also what `clickhouse-client` inside the ClickHouse pod logs in as) and
whoever runs that pod can rewrite the trail, and so can an external ClickHouse user you grant
more than the bundled grants. The integration tests' datastore (the root
`docker-compose.yml`) deletes audit rows as its admin user.

### What is recorded

Each row has `actor` (the signed-in user's email), `action`, `target_type`,
`target_id` and JSON `details`. `details` carries `actor_user_id` (the stable
user id), `api_key_id` when the request authenticated with an API key (for an agent access token, the token's id, with
`agent_identity_id` naming the registered identity), and
`client_ip` when one was resolved (see Client address). Executor, note and suppression rows are built by their own writers and carry the same `api_key_id` and `agent_identity_id` when the request used a machine credential, so two credentials of one owner stay distinguishable there too. A row with no
principal is written with the actor `unknown`; the `graph user` commands write
the actor `cli`. No row carries a password, password hash, TOTP seed, session
token, API key (or its prefix), connector credential value, Slack bot token or
webhook URL.

Admin actions. Each row is written after the change has committed. If
ClickHouse refuses the write, the change stands and serve (or the `graph user`
command) logs `AUDIT WRITE FAILED` at error level: alert on that line. The
`graph user` commands refuse to run when ClickHouse cannot be reached.

| Action | Target | Written when | Details |
|---|---|---|---|
| `connector.create` | `connector` | `POST /api/connectors` (the children an `aws_org` connector's discovery creates are not rows) | `type`, `name`, `event_source`, `mode`, `config_keys` (key names only) |
| `connector.mode_change` | `connector` | every `PUT /api/connectors/{id}/mode` that finds the connector, including a set to the mode it already had | `before`, `after` (`read_only` / `read_write`), read under the row lock of the update |
| `connector.disk_scan_change` | `connector` | every `PUT /api/connectors/{id}/disk-scan` that changes the mode | `before`, `after` (`off` / `existing_snapshots` / `create_snapshots`), `role` (the disk-scan principal's identifier), `actor`, `at` |
| `connector.environment_change` | `connector` | every `PUT /api/connectors/{id}/environment` that finds the connector | `before`, `after` (each `environment` and `accounts`), read under the row lock of the update |
| `connector.eks_discovery_change` | `connector` | every `PUT /api/connectors/{id}/eks-discovery` that updates an AWS connector | `before`, `after` (each `enabled` and `allow_cidrs`), `by`, `at` |
| `connector.delete` | `connector` | `DELETE /api/connectors/{id}` | `type`, `name`, `mode`, `children_disabled` (an `aws_org` connector's children) |
| `connector.purge` | `connector` | `POST /api/connectors/{id}/purge` finished | `type`, `name`, `accounts`, `assets_deleted`, `findings_resolved`, `edges_deleted` |
| `connector.purge_failed` | `connector` | a purge stopped part way | the same, counting what it had already removed, plus `error` |
| `auth.user_create` | `user` | `POST /api/users` or `graph user create` | `email`, `role` |
| `auth.user_provision` | `user` | a first SSO sign-in creates the account (actor: the new user) | `email`, `role`, `via` (`oidc` with `issuer`, or `oauth2_proxy`) |
| `auth.user_role_change` | `user` | a `PATCH /api/users/{id}` that sets `role` | `email`, `before`, `after`; `sessions_revoked` for a promotion under `REQUIRE_ADMIN_TOTP` |
| `auth.user_disable` / `auth.user_enable` | `user` | a `PATCH /api/users/{id}` that sets `disabled` | `email`, `was_disabled`; `sessions_revoked` on disable |
| `auth.user_delete` | `user` | `DELETE /api/users/{id}` (the user's sessions and API keys go with it) | `email`, `role` |
| `auth.sessions_revoke` | `user` | `POST /api/users/{id}/revoke-sessions` | `email`, `sessions_revoked` |
| `auth.totp_enroll` | `user` | `graph user totp` | `email`, `replaced` (true: an enrolled seed was reset) |
| `auth.totp_remove` | `user` | `graph user totp --remove` | `email` |
| `auth.password_reset` | `user` | `graph user password` (ends the user's sessions) | `email`, `sessions_revoked` |
| `auth.token_issue` | `user` | `graph user token` | `email`, `role`, `expires_at` |
| `auth.login` | `user` | a session starts: a password sign-in, or a Google, Okta, IAP or oauth2-proxy sign-in (actor: the user) | `email`, `method` (`password`, `oidc` with `issuer`, or `oauth2_proxy`); `totp` (enrolled) for a password sign-in |
| `auth.login_failed` | `user` (`target_id` the account the sign-in matched, or empty; an SSO refusal names one only for `disabled` and `identity_mismatch`, since its domain, hosted-domain, group and verified-email gates refuse before any account is looked up) | a refused password sign-in, whatever the failed factor; a Google or Okta callback, IAP or oauth2-proxy sign-in refused after the identity provider vouched for the identity (actor `unknown`) | `method` (`password`, `google`, `okta`, `iap`, `oauth2_proxy`), `reason` (`unknown_email`, `wrong_password`, `disabled`, `admin_totp_required`, `wrong_or_missing_totp`, `totp_replayed`, `email_unverified`, `domain_not_allowed`, `hosted_domain_not_allowed`, `required_group_missing`, `identity_mismatch`), `email` as typed or asserted (left out, with `email_malformed: true`, when it is not an email address) |
| `auth.logout` | `user` | `POST /api/auth/logout` with a session cookie, an oauth2-proxy session replaced because the proxy now vouches for someone else, or one ended because its ID token no longer passes the domain, `hd` or group gate | `reason` (`sign_out`, `proxy_identity_changed`, `proxy_access_revoked`) |
| `auth.api_key_refused` | `api_key` | a session-only route refused an API key (see API keys) | `route` |
| `apikey.create` | `api_key` | `POST /api/keys` | `owner_user_id`, `name`, `scope`, `expires_at` |
| `apikey.revoke` | `api_key` | `DELETE /api/keys/{id}` | `owner_user_id` |
| `agent_identity.create` | `agent_identity` | `POST /api/agent-identities` | `name`, `issuer`, `audience`, `subject`, `scope`, `max_ttl_seconds`, `owner_user_id` |
| `agent_identity.enable` / `agent_identity.disable` | `agent_identity` | `PATCH /api/agent-identities/{id}` | `issuer`, `subject` |
| `agent_identity.delete` | `agent_identity` | `DELETE /api/agent-identities/{id}` | `issuer`, `subject` |
| `agent_identity.exchange` | `agent_identity` | a workload token was exchanged (`POST /api/auth/agent-token`; no actor user) | `issuer`, `subject`, `token_id`, `expires_at`, `ttl_seconds`; never a token |
| `agent_identity.exchange_failed` | `agent_identity` | an exchange for a registered identity was refused, at most 10 a minute per identity per process | `issuer` (from the unverified token), `reason`: `token_verification_failed`, `claim_mismatch` or `identity_changed`; `suppressed_failures` when earlier failures were not written. A token for an unregistered issuer or subject is logged, not audited |
| `notify.channel_create` | `alert_channel` | `POST /api/alerts/channels` | `type`, `name`, `enabled`, `slack_channel` or `webhook_host` |
| `notify.channel_update` | `alert_channel` | `PUT /api/alerts/channels/{id}` | `type`, `name`, `enabled`, `slack_channel` (Slack), `webhook_host` only when the request replaces the webhook URL, and `secret_replaced` (a new bot token or webhook URL was stored) |
| `notify.channel_delete` | `alert_channel` | `DELETE /api/alerts/channels/{id}` | `type`, `name`, `enabled`, `slack_channel` (Slack); no `webhook_host`, since the stored webhook URL stays sealed (the channel's `notify.channel_create` row names it) |
| `policy.update` | `approval_policy` | `PUT /api/policy` | `before`, `after` (`suggest_threshold`, `action_rules`), read under the row lock of the update |
| `owner_settings.update` | `owner_settings` | `PUT /api/settings/ownership` | `before`, `after` (each `tag_keys` and every `alias_groups` entry, `canonical` and `aliases`), the before value read under the row lock of the write |
| `finding.resolve` | `finding` | `POST /api/findings/{id}/resolve` | `reason` (the person's text), `severity`, `score_band`, `must_fix_class` |
| `finding.resolve_refused` | `finding` | the same route refused an API key for that finding (see API keys) | `refusal` |
| `savedquery.create` / `savedquery.delete` | `saved_query` | `POST /api/saved-queries` / `DELETE /api/saved-queries/{id}` | `name`, `cypher`, `schedule`, `enabled`, `alert_on_change`, `alert_severity`, `alert_channel_ids` (for a delete, the definition it removed) |
| `savedquery.update` | `saved_query` | `PUT /api/saved-queries/{id}` | `before`, `after` (the same fields; `before` is read just before the update) |

Other than the sign-in and API-key refusals above and `suppress.refused`
below, a request refused before it changes anything (a validation error, a
missing row, a self-action, the last admin) writes no admin-action row.

Remediation and review, written by their own domains:

| Action | Written when |
|---|---|
| `executor.execute_intent` | before every cloud call; if it cannot be written the call is refused |
| `executor.execute` / `executor.execute_failed` / `executor.execute_outcome_unknown` | after the call: success, failure, or cut off after its intent row |
| `executor.dry_run` | a dry run |
| `executor.approve` | a second admin mints a grant |
| `executor.refused` | a grant or decision run refused for who asked, before Execute |
| `executor.run_marked_failed` | an admin releases a stalled decision run |
| `suppress.suppress` / `suppress.unsuppress` / `suppress.review` / `suppress.carry` | a finding is suppressed, unsuppressed, reviewed, or its suppression carried to a superseding finding |
| `compliance.exception_create` / `compliance.exception_revoke` | an admin marks a resource intentionally out of a compliance control's requirement, or revokes the mark (target type `compliance_exception`, target: `<control id> <check id> <resource id>`; details: `control_id`, `check_id`, `resource_id`, and for a create `reason` and `expires_at`, plus `previous_expires_at` and `previous_reason` when it re-marks an existing exception) |
| `suppress.refused` | an API key asked to suppress or renew a finding only a person may (details: `reason`, `operation`) |
| `note.add` / `note.confirm` / `note.delete` | a note is added, confirmed or deleted (target: the asset or finding it is on; details: `note_id`, and for an add its `status`, `author_kind` and `expires_at`; a delete also records the note's `author`, `status` and full `body`, so a deleted note's text stays in the audit trail for the audit retention period) |
| `skill.install` / `skill.update` | a skill is installed, or a new revision of one (target type `skill`, target: the skill name; details: `version`, `digest`, `revision`, `enabled`, `required`, `requires_tools`, and for an update `previous_digest` and `previous_version`) |
| `skill.enable` / `skill.disable` / `skill.require` / `skill.unrequire` | a skill is switched on or off for agents, or marked required or not (target: the skill name; details: `digest`, `version`, `revision`). A request for the state it is already in writes no row |
| `skill.delete` | an installed skill is deleted (target: the skill name; details: `digest`, `version`, `revision`, `enabled`, `required`; every revision stays in storage) |
| `runtime_events.expected_set` / `runtime_events.expected_confirm` / `runtime_events.expected_clear` | a rule's expected mark is set, confirmed or cleared (target: the asset; details: `source`, `rule`; a set also records `status`, `author_kind`, `reason`, `expires_at` and the new `revision`, and, when it replaced a mark, that mark's `replaced_status`, `replaced_author_kind` and `replaced_set_by`; a confirm the `set_by`, `author_kind`, `reason`, `expires_at` and the `confirmed_revision`; and a clear, taken from the row actually deleted, its `status`, `author_kind`, `set_by`, `reason` and `revision`) |
| `runtime_events.refused` | the runtime-events service refused a delivery (target: the cluster named in the path, or `unknown` for an invalid name; details: `reason`, one of `forbidden`, `rate_limited`, `cluster_not_found`, `invalid`, `too_large` or `error`, the `events` in the request, and `runtime_events_key_id` when a key was presented). At most three rows, then one a minute, are written per caller and reason; a refusal over that budget is a warning log line with its reason and caller, not a row. Accepted deliveries are not audited; each is one log line with its counts. Refusals before the service are not recorded by it: a key of another restricted scope is refused by `RequireAuth` with a `SECURITY: restricted-scope API key refused outside its routes` warning log and no audit row (`auth.api_key_refused` belongs to the session-only routes), a role below viewer is a plain 403 from `RequireRole` with no row, and a body whose declared length is over 1 MiB is a 413 from the body-limit middleware with no row |
| `runtime_events.promoted` | with `RUNTIME_EVENT_FINDINGS=critical`, a critical runtime sensor event raised an alert-only finding (target: the finding; details: `runtime_events_key_id`, `asset_id`, `sensor`). At most 30 rows at once, then one a minute, per key: the promotion budget ([ADR 103](adr/103-runtime-events-as-alerts.md)) |
| `governor_verdict` | a queue verdict, signed in or by email link |
| `governor_execution` | a decision's fix ran through approve-and-run |
| `decision` | the agent's remediation decision for a finding |
| `chat.live_read` / `mcp.live_read` | a live cloud read from chat or an MCP client |

Not recorded in `audit_events`: a sign-in request refused before any identity
provider vouched for an identity (a bad OAuth state, a failed code exchange,
an invalid IAP assertion, an oauth2-proxy request whose ID token or shared
secret did not verify) and a password sign-in answered 429 by the rate limit,
which serve logs at warn; a session that expires, or ends because its user
was disabled, deleted or had their sessions revoked (those admin actions have
their own rows); connector sync and connection tests;
saved-query runs; intel domains and
phishing triage; alert-channel tests; reads, raw Cypher and MCP queries, per
call. The serve log has some of these; it is not a durable record.

A refused IAP or oauth2-proxy sign-in (domain not allowed, a required group
missing) is refused again, and written again, on every request the proxy
forwards for that person without a session, until they stop.

### Tamper-evidence

If you need tamper-evidence:

- keep the bundled split, or on an external ClickHouse give serve, the worker
  and the scanner a user with only `INSERT` and `SELECT` on `audit_events` and
  keep DDL and `ALTER ... DELETE` to the user `migrate` runs as
  ([the grants](../deploy/README.md#external-datastores)); and/or
- export audit rows off the box (for example a scheduled
  `SELECT ... FROM audit_events WHERE ts > ...` into your SIEM or write-once
  storage).

## Network policy

- The Helm chart's NetworkPolicy is on by default (`networkPolicy.enabled`;
  [deploy/README.md](../deploy/README.md#network-policy) has the table).
  Postgres and ClickHouse accept their client ports only from serve (with its
  migrate init container), the worker and the scanner, the pods that hold
  their credentials; the worker's graph RPC accepts serve only; the
  scanner accepts nothing. serve's API port accepts every source until you set
  `networkPolicy.ingressNamespace` (the ingress controller's namespace) and
  `networkPolicy.nodeCIDRs` (kubelet probes; the render fails without them):
  probes come from the node address, which no namespace matches, so the
  default cannot limit serve without breaking its probes. A load balancer that
  targets pod IPs directly (the AWS Load Balancer Controller in IP target
  mode, GKE container-native load balancing) connects from its own addresses,
  so its subnets or health-check ranges go in `nodeCIDRs` too.
  `nodeCIDRs` without `ingressNamespace` fails the render, since it would
  restrict nothing. `config.oauth2Proxy` requires `ingressNamespace`. serve's probe shares its API port, so anything
  on the node network can still reach serve: prefer ID-token verification for
  oauth2-proxy. The objects need a CNI that enforces NetworkPolicy (Calico or
  Cilium do; not every CNI does); on any other they do nothing.
- The policy restricts ingress only. Collectors need egress to cloud APIs.
  If your cluster can restrict egress, block the cloud metadata endpoint
  (`169.254.169.254`) for the graph pods unless they use it for workload
  identity.
- Keep Postgres, ClickHouse and the worker RPC off public networks.
- The chart's bundled Postgres and ClickHouse are plaintext on the pod network
  until you give them certificates (`postgres.tlsSecret` with `sslMode`,
  `clickhouse.tlsSecret` with `secure` and `tlsVerify`; see
  [deploy/README.md](../deploy/README.md#datastores--in-cluster-default)).
  Docker Compose connects in plaintext (`sslmode=disable`) on its own network.
- Vulngraph also calls out on its own: threat-intel feeds (CISA KEV, EPSS, OSV,
  the OpenSSF malicious-packages feed, Amazon and Oracle Linux advisories),
  crt.sh for domain monitoring, the registries of your running container
  images and the subdomain-takeover probe.
  [Network egress](configuration.md#network-egress) lists every destination,
  what it sends and its switch. `OFFLINE_MODE=true` turns off all of them except the
  takeover check's DNS lookups, which go to the worker's resolver. For defence in depth
  add an egress policy as well; the chart's NetworkPolicy restricts ingress
  only.
