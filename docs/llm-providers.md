# LLM providers

Vulngraph uses an LLM for remediation reasoning, the severity adjudicator, natural-language →
graph query translation, the investigation chat, plan refinement, CT-log phishing triage
and advisory drift analysis. **All of it is optional** — with no provider configured
those features are off (503 / heuristic triage) and inventory, graph, checks, scanning and
scoring all run normally. Findings are scored but not reasoned about: the decide job for a
finding is cancelled (not retried) and no decision is recorded, and once a provider is
configured a finding is re-decided when it next changes, or when the sweep re-enriches it
after its backstop (`ENRICH_MAX_AGE` ±25%, 18–30h by default); a large backlog drains over several sweeps.

Providers connect through one of two backends (design: [ADR 084](adr/084-provider-neutral-llm-seam.md)).
Protocol compatibility does not establish model quality; verify the capabilities below for your endpoint.

| Variable | Meaning |
|---|---|
| `LLM_PROVIDER` | `anthropic` or `openai` (any OpenAI-compatible server). Empty = inferred. |
| `LLM_API_KEY` | API key for that provider. Not needed for a keyless local server. |
| `LLM_BASE_URL` | Endpoint override. Required for every OpenAI-compatible server that isn't OpenAI itself. |
| `LLM_MODEL` | Capable model (reasoning, chat, translation). Required on `openai`; defaults to `claude-opus-5-5` on `anthropic`. |
| `LLM_FAST_MODEL` | Model for CT-log phishing triage, currently the only `TierFast` caller. Defaults to `claude-haiku-4-5` / `LLM_MODEL`; does not reroute chat, query translation or security reasoning. |
| `LLM_REASONING_EFFORT` | `openai` only: `reasoning_effort` (`low`/`medium`/`high`) for reasoning models. |
| `REASON_MODEL`, `ADJUDICATOR_MODEL`, `DRIFT_ANALYSIS_MODEL` | Per-feature model overrides on the same configured backend. |

Inference when `LLM_PROVIDER` is empty: `ANTHROPIC_API_KEY` set → anthropic;
`OPENAI_API_KEY` set → openai; only `LLM_BASE_URL` set → openai (local server);
only `LLM_API_KEY` set → anthropic.

## Examples

```sh
# Anthropic (the default the prompts were tuned on)
ANTHROPIC_API_KEY=sk-ant-...

# OpenAI
LLM_PROVIDER=openai LLM_API_KEY=sk-... LLM_MODEL=gpt-5 LLM_FAST_MODEL=gpt-5-mini

# OpenRouter / LiteLLM / any gateway
LLM_PROVIDER=openai LLM_BASE_URL=https://openrouter.ai/api/v1 LLM_API_KEY=sk-or-... \
  LLM_MODEL=anthropic/claude-opus-4.8

# Azure OpenAI (v1 API)
LLM_PROVIDER=openai LLM_BASE_URL=https://<resource>.openai.azure.com/openai/v1 \
  LLM_API_KEY=<key> LLM_MODEL=<deployment-name>

# Google Gemini (OpenAI-compatible endpoint)
LLM_PROVIDER=openai LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai \
  LLM_API_KEY=<key> LLM_MODEL=gemini-2.5-pro

# Local inference — prompts go to this endpoint; other configured egress is independent
LLM_BASE_URL=http://localhost:11434/v1 LLM_MODEL=qwen3:32b
```

Helm: set `llm.provider` / `llm.baseURL` / `llm.model` / `llm.fastModel` /
`llm.purposeModels` and `secret.llmApiKey`. `helm --set` splits a value on commas, so put
`llm.purposeModels` in a values file, or escape each comma (`--set llm.purposeModels='chat=a\,nl_query=b'`).

## Thinking on the anthropic backend

Reasoning and adjudication ask for adaptive thinking (`thinking: {type: "adaptive"}`).
Whether a model gets it is decided by family and version, not a fixed list, so new releases
and dated snapshots are covered: every Fable and Mythos model, and Opus/Sonnet 4.6 or later
(`claude-opus-5-5`, `claude-sonnet-5-5`, `claude-fable-5-1`, `claude-opus-4-8`, …). Haiku
4.5 and older tiers reject adaptive thinking, so a request on them goes out without it and
the reasoner logs `model does not support the provider's reasoning mode`.

## What a model needs

- **Tool calling** (OpenAI `tools` format) — the chat agent's investigation loop.
- **JSON-schema output** (`response_format: json_schema`) — reasoning and adjudication.
  Sent non-strict; replies are validated in code either way, and a malformed reply fails the
  job rather than acting on it.
- **Streaming** (SSE) — chat and plan refinement.
- **A plain-text reply format** — Ask AI (natural-language → Cypher). The model replies with an
  `INTERPRETATION:` line, a `NOT_APPLIED:` line per part of the question it could not express, and
  the query after `CYPHER:`. A model that returns only the query still works; the page then shows
  what the query checked but no interpretation. The generated query always goes through the
  read-only guard before it runs.

If Ask AI reports "the AI provider returned an error", the provider rejected the call: the server
log (`nl graph query failed: provider error`) holds its reply. A common cause is a model served on
the other backend's API, for example a Claude model behind an endpoint that only accepts
`/v1/messages` configured with `LLM_PROVIDER=openai`.

Local or cheaper hosted models are candidates to evaluate, not validated substitutes for
every task. Run the golden-set gate against your model before trusting its proposals.
The reasoning and adjudication sets contain 10 and 8 coarse cases, each sampled once (see
[ADR 038](adr/038-reasoning-eval-harness.md)), so passing it is a minimum bar, not a measure
of decision quality:

```sh
LLM_BASE_URL=http://localhost:11434/v1 LLM_MODEL=qwen3:32b \
  go test -tags=eval ./internal/reason/ -v
```

## Usage and budgets

Every model call is recorded in the `llm_usage` ledger with its purpose (`chat`,
`nl_query`, `refine`, `reason`, `adjudicate`, `ct_triage`, `drift_analysis`), model, token
counts and an estimated cost from `LLM_PRICES`. Admins see the month in Settings → Policy & Budgets → LLM Usage (`GET /api/llm/usage`).

- Anthropic reports usage on every reply. On the `openai` backend, streamed calls send
  `stream_options: {"include_usage": true}` to get the final usage chunk; a server that
  ignores it (or any reply without usage) is charged its **worst case**: every request byte
  as an input token and the whole output budget as output. The usage view counts these as
  `unreported_calls`. A failed call is charged the same way.
- Costs are estimates. No vendor price is built in as truth: unpriced models use a high
  fallback, so set `LLM_PRICES` (see [configuration](configuration.md#llm-provider)).
- Each call stores whether it was charged at that fallback, so the usage view's
  `default_price_used_for_models` and `default_priced_usd` cover calls made before a model
  was added to `LLM_PRICES`; `unpriced_models` lists the models the current table still
  leaves at the fallback. Calls recorded before this was stored are counted in
  `price_source_unknown_calls` and `price_source_unknown_usd`, `price_source_known` is false,
  and `price_source_note` says that the price source is unknown for those earlier calls.
- `LLM_MONTHLY_BUDGET_USD` measures all recorded spend and stops background work when reached (or when
  the ledger is unreadable). `LLM_INTERACTIVE_MONTHLY_BUDGET_USD` caps interactive spend
  separately, so background spend never cuts a user off. Both default to unlimited.
  Reservations are per process: simultaneous calls on other replicas can overshoot a cap.
  Interactive calls proceed if their spend ledger cannot be read; background calls fail closed.
  These are admission budgets, not a strict provider billing ceiling.
- `drift_analysis` is background spend: when the total budget is reached or the ledger is unreadable, the
  batch is recorded as unknown, never as "no scan needed".

```sh
LLM_MONTHLY_BUDGET_USD=200
LLM_INTERACTIVE_MONTHLY_BUDGET_USD=50
LLM_PRICES='{"claude-opus":{"input":10,"output":50,"cache_read":1},"claude-haiku":{"input":2,"output":10}}'
```

(Illustrative numbers showing the format and prefix matching; take real ones from your provider.)

Each entry can also carry `"cache_write"`, the price per million tokens your provider charges to
write a prompt to its cache. Chat now writes its conversation to the provider's cache, so set it
from your provider's price list to keep recorded spend accurate: without it, cache writes are
charged at twice the input price.

## Controlling inference cost

Keep infrastructure cost and inference cost separate. The usage ledger covers model calls
made by Vulngraph; it does not include an external agent's model bill, cloud API/scanning
charges, database resources or a local inference server's CPU/GPU and operations.

| Mode or feature | What ships today | Cost implication |
|---|---|---|
| No configured model | Inventory, correlation, checks, deterministic scoring, direct graph queries and deterministic MCP tools | No Vulngraph inference calls; hosting and collection still cost resources |
| External agent with a read key | Tools such as `get_asset_context`, `get_finding_context`, `get_alert_context`, `search_assets` and read-only `run_cypher` | The agent pays for its own inference; these tools do not invoke a second model in Vulngraph |
| `graph_query`, chat and translation | Server-side model calls using the configured capable model | An external agent calling `graph_query` can pay for both its own reasoning and Vulngraph's translation; prefer deterministic tools when they answer the question |
| CT-log phishing triage | `LLM_FAST_MODEL` | This is the current automatic fast-tier route; it is not a system-wide cheap-model switch |
| Chat, query translation, refinement and CT triage | `LLM_PURPOSE_MODELS` | Optional per-purpose model, e.g. `chat=claude-sonnet-4-5,nl_query=claude-haiku-4-5`. Unset keeps today's routing (CT triage on the fast tier, the rest on `LLM_MODEL`). Only these four purposes can be routed; naming an unknown purpose, an empty model, or `reason`, `adjudicate` or `drift_analysis` fails startup. A routed model must exist on the configured provider and endpoint (one process has one backend). Set `LLM_PRICES` for each routed model; startup warns when one is priced only by `"*"` or the default. On the `openai` format the ledger records and prices the model name the response reports, so price the names your endpoint reports (for example `openai/gpt-5` on OpenRouter). A reported name missing from `LLM_PRICES` is charged at `"*"` or the high default, which is deliberately conservative and can exceed the reservation; a call is never charged below the price of the model requested |
| Reasoning, adjudication and drift analysis | Explicit per-feature model overrides | Choose a cheaper model only after validating that feature; there is no automatic cheap-to-capable escalation router |
| Repeated decisions | Context-fingerprint reasoning cache, with an age limit; policy and verification still run | An unchanged valid cached plan avoids a new reasoning call |
| Provider prompt caching | Cacheable system blocks and usage accounting | Savings depend on provider support, minimum prefix length and actual cache hits; measure reported cache tokens |

One process uses one configured backend, endpoint and credential. Different model names
can use that endpoint; combining local and hosted providers requires an operator-managed
compatible gateway or a future routing implementation. Changing `LLM_MODEL` affects chat
and query translation as well as features without overrides.

For a low-cost deployment, start without a model or use an external agent with deterministic
tools. Enable individual built-in features as needed. Set interactive and background budgets
and inspect Settings → Policy & Budgets → LLM Usage by purpose before selecting a cheaper model. The
`CHAT_MAX_TOKENS_PER_TURN`, `CHAT_MAX_TOOL_CALLS_PER_TURN`, history and timeout limits bound repeated
tool-loop work ([configuration](configuration.md#llm-provider)); smaller values may end an
investigation earlier, so test that tradeoff. A background agent should investigate relevant
changes and bounded context, not repeatedly send the entire inventory to a model.

### Price evidence is not quality evidence

As of 2026-11-28, these official Claude API prices illustrate the available range. The
example normalizes 1,000 calls to 4,000 billable input and 500 billable output tokens each,
including any billed thinking, with no caching, retries, batch discount or other modifiers.
Actual prompts can tokenize differently across models.

| Model | Input / output USD per million tokens | Example total | Vulngraph status |
|---|---|---|---|
| [Opus 5.5](https://platform.claude.com/docs/en/models/opus-5-5/overview) | $4 / $20 | $26.00 | Configured Anthropic capable default; not a claim of broad task accuracy |
| [Haiku 4.5](https://platform.claude.com/docs/en/models/haiku-4-5/overview) | $1 / $5 | $6.50 | Configured Anthropic fast default, used for CT triage |
| [Haiku 5.5](https://platform.claude.com/docs/en/models/haiku-5-5/overview) | $0.10 / $0.50 for prompts up to 100,000 tokens | $0.65 | Protocol and quality evaluation candidate; no default change claimed |

The current Anthropic adapter's adaptive-thinking selection excludes Haiku. A reasoning request
on Haiku 5.5 therefore reports reasoning skipped and uses the ordinary token budget, despite
the provider advertising adaptive thinking for that model. Verify or update that routing before
comparing reasoning tasks; a model name alone does not establish feature compatibility.

The price ratio is not a measured reduction in deployment cost. Haiku 5.5 has higher rates
above 100,000 prompt tokens. Recheck current provider pricing and set `LLM_PRICES` accordingly;
its fixed per-model price table does not represent prompt-length tiers. Use conservative
rates when requests can cross a tier. Provider batch discounts require an asynchronous
batch integration; the current Complete/Stream client does not submit provider batch jobs.

Before promoting a cheaper model, replay the same bounded tasks and evidence against both
models. Record version, prompt, tokens, tool calls, cache hits, retries, latency and total
cost. Judge grounded answers, unknown-data handling, missed risks and invalid tool arguments,
not only JSON validity. Use cost per correctly completed investigation, including escalation
and retry costs. The two small golden sets are a starting regression gate; neither they nor
the database performance fixtures establish an autonomous agent's security accuracy.

## Data egress

Prompts contain finding details, resource identifiers, graph context and (in chat) live
cloud API results. Attacker-influenceable text is fenced as untrusted data, but it is still
sent to the provider. A local endpoint keeps these calls local only if that server does not
forward them. Other configured egress remains independent, and an external agent can send
the MCP results it receives to its own provider. See [network egress](configuration.md#network-egress).
