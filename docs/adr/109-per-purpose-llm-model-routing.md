# ADR 109 — Per-purpose model routing in the metering client

**Status:** accepted (extends [ADR 084](084-provider-neutral-llm-seam.md) and [ADR 085](085-agent-runtime.md) §7)

## Context

ADR 084 replaced per-call-site model pins with two tiers, and only CT-log triage uses the
fast tier, so chat, query translation and refinement all run on `LLM_MODEL`. The biggest
available saving is running interactive purposes on a cheaper model, but that needs a seam
that covers every call site. ADR 085 §7's budget reservation also priced `Request.Model`,
which is empty for tier-based calls, so a call was reserved at the `"*"` price or the high
default rather than the price of the model it ran on.

## Decision

1. **The metering client resolves the model.** Before reserving, `llmusage` fixes the model
   a call runs on: a caller's own `Request.Model` pin, else the purpose's route, else the
   backend's tier model (`llm.ModelResolver`). The resolved model is set on the request, so
   the reservation, the provider call and the ledger row agree, and a failed call is
   recorded under it rather than "unknown".
2. **`LLM_PURPOSE_MODELS`** (`purpose=model` pairs) routes `chat`, `nl_query`, `refine` and
   `ct_triage`. It is validated at startup. `reason`, `adjudicate` and `drift_analysis` are
   rejected: their models are pinned by their own settings and gated by eval
   golden sets (reason and adjudicate: [ADR 038](038-reasoning-eval-harness.md); drift analysis:
   its own eval in `internal/reason/drift_eval_test.go`). Unset changes nothing.
3. **The ledger prices the dearer of the requested and the reported model.** The OpenAI-format
   backend records the model the response names (a gateway may route elsewhere), but a
   reported name the price table does not list, or lists at `"*"` of zero, must not make a
   call cheaper than the price it was reserved at. When the reported model is cheaper, its
   ledger row carries the requested model's price under the reported name, so per-model
   lines can overstate the cheaper model; totals are right.

## Consequences

- A routed model must exist on the one configured provider and endpoint; routing does not
  mix providers.
- `LLM_PRICES` keys must match the reported model name on the OpenAI format. Startup warns
  when a routed model is priced only by `"*"` or the default.
- Quality of a routed purpose is the operator's to validate; nothing here escalates from a
  cheap model to a capable one.
