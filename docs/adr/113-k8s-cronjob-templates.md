# ADR 113 — CronJobs are collected as their pod template

**Status:** accepted (extends [ADR 058](058-k8s-workload-assets.md))

## Context

The Kubernetes connector collected Deployments, StatefulSets, DaemonSets and Jobs (ADR 058) but
not CronJobs. A CronJob's pods exist only while a run is in flight. Between runs nothing in the
inventory said what it runs, under which ServiceAccount, or with what security context. A run's
pods were judged by the pod checks and rolled up to that run's Job, which is ephemeral, so the
finding left with it.

## Decision

- **`k8s_cronjob` asset**, ID `<cluster>/cronjob/<namespace>/<name>` like the other controllers.
  Its job template goes through the same pod mapping a manifest's template already uses
  (`templateMetadata`, shared with `DeclaredPod`). The asset therefore carries every key a
  `k8s_pod` check reads, with the runtime keys absent and an empty phase, plus `schedule`,
  `suspend`, `concurrency_policy` and `time_zone`.
- **Pod checks run on it.** `checks.podTemplateTypes` widens every `k8s_pod` check to
  `k8s_cronjob`. `Check.AssetTypes` is the one statement of that, and `AppliesTo`,
  compliance's evidence sample and the coverage index read it. The finding stays on the CronJob:
  `WorkloadOwnerID` rolls up only pod findings.
- **Edges from the spec, emitted by the collector.** `runs_in` its namespace. `executes_as` its
  ServiceAccount, only when the namespace's ServiceAccounts were listed and include it, which
  is the same proof the RBAC `binds` producer requires. `runs_image` for each image pinned by
  digest, together with that `container_image`. A tag names no digest, so it gets no edge. The
  CronJob loads on `K8sWorkload`, so the existing reroutes take these edges
  (`ExecutesAsK8sServiceAccount`, `RunsImage`).
- **`controls` (CronJob → Job)**, from the Job's controller ownerReference, emitted only to a
  CronJob listed in the same sweep. This reverses ADR 058's "no ownership edge" for this one
  shape: the CronJob is the Job's stable identity, and the Job's own ID changes on every run.
  It is `TierUnsynced` with `DirNone`. It is lineage, not reach or risk, and stays in ClickHouse.
- **Completeness.** A failed or refused CronJob list makes the sweep partial and claims nothing,
  with no permission carve-out. An install whose RBAC predates CronJobs is exactly the case in
  which every stored CronJob would otherwise read as deleted. Remote EKS names the refused
  `cronjobs.batch` the way it names any other 403.

## Consequences

- A privileged or root CronJob is reported between runs, on an asset that persists.
- An install that applies its own collector RBAC must add `list` on `batch/cronjobs`. Until it
  does, every sync is partial and no deletion runs.
- The graph rebuilds once: the K8sWorkload label's asset types changed, which changes the
  registry fingerprint.
- Not done: the IaC manifest join (`declared_k8s_workload` → live `k8s_cronjob`, `defined_in`).
  The posture of a declared CronJob is already judged (`ParseK8sPosture`).
