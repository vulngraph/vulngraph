# FAQ

**Does it need write access to my cloud?** No. Connectors start read-only and the executor rejects any
action on a read-only connector before it makes a cloud call. Write access needs an admin to switch a
connector to `read_write`, give its role the permissions, and then approve each action, with a second
admin for destructive ones. The optional executor is for emergency containment; read-only connectors
hide non-runnable cloud-write controls. Your own agent can instead open an IaC PR under your review
rules, link it and check the outcome after a cloud sync.

**Do I need an LLM?** No. Inventory, checks, scanning and scoring work without one. An LLM adds the
plain-English query box, chat and fix proposals, and it only proposes
([providers and what is sent](llm-providers.md)).

**Can I use a cheaper model or an external agent?** Yes, through the documented provider or MCP
interfaces. `LLM_FAST_MODEL` currently selects only CT phishing triage; it does not automatically
reroute every feature. An external agent can call deterministic tools without a second Vulngraph model
call. Its own inference cost is separate. Agents connect with OAuth or an API key and can be limited
to some tools and accounts. Start with `?profile=developer`; Finding Detail's **Continue with my agent**
copies a prompt, and an admin can teach missing context inline ([agent access](agent-access.md)). Cheaper hosted and local models still need task-specific
quality checks; see [cost controls](llm-providers.md#controlling-inference-cost).

**What leaves my network?** See [the egress list](configuration.md#network-egress). By default, OSV receives
package coordinates and image source-commit hashes when available; monitored domains go to certificate-transparency
search. `OFFLINE_MODE=true` turns off the default-on feeds and other listed switchable calls, not configured
integrations. The takeover check's DNS lookups have no switch.

**Why Postgres and ClickHouse?** Postgres holds transactional state: users, connectors, jobs and approvals.
ClickHouse holds assets, edges, findings and the audit log at scale, and the graph engine is rebuilt from it.

**What happens when it cannot read something?** Collection records partial/unknown coverage and refuses
deletion based on incomplete enumeration. This does not make every negative graph answer conclusive:
for example, relationship expiry after a long producer outage is still a freshness gap. Check
[known limitations](known-limitations.md) and the source's last successful observation.

**How fresh is the data?** Every connector fully re-syncs every 2 hours by default, as often as every 5
minutes if you set `SYNC_INTERVAL`. Syncs enqueue/coalesce correlation and graph work. An AWS account
whose CloudTrail history shows a write since its last read syncs within minutes
([AWS changes from CloudTrail](connecting.md#aws-changes-from-cloudtrail)). GitHub
webhooks and [signed change notifications](connector-change-events.md) from a provider enqueue earlier
syncs, an API call can do the same, and EC2 security-group rule changes can refresh one group from a
queue. Queueing, collection, correlation and publication add latency; a trigger is not an instant fresh
graph. Without a trigger, cloud connectors run on the schedule. Inventory changes can receive advisory drift analysis, and
**Verify live** checks a finding against the cloud right now. [Set it up](getting-started.md#5-keep-the-data-fresh).

**Can I try it without installing a database?** Yes: `graph scan` checks one account from environment
credentials and stores nothing ([quick scan](quick-scan.md)), and `graph scan demo` runs the bundled
demo account.

**What is it not?** Not an agent on your hosts, not a SIEM, not an auto-remediator and not a replacement
for your other controls. See [known limitations](known-limitations.md).
