# Choosing a deployment

Vulngraph is one container image (`ghcr.io/vulngraph/vulngraph`, Linux AMD64 and ARM64) plus Postgres and
ClickHouse. The same image runs every role, so the options below differ in what runs the containers and
the datastores, not in what Vulngraph does.

| option | for | datastores | where to start |
|---|---|---|---|
| [Docker Compose](#docker-compose) | evaluation, a demo, one machine | bundled containers | [`deploy/docker-compose`](../deploy/docker-compose/README.md) |
| [Helm on Kubernetes](#helm-on-kubernetes) | production on a cluster you run | bundled StatefulSets or external | [`deploy/README.md`](../deploy/README.md), [`deploy/helm-chart`](../deploy/helm-chart/graph) |
| [AWS ECS Fargate](#aws-ecs-fargate) | production on AWS without Kubernetes | external (managed) | [`deploy/terraform/aws-ecs`](../deploy/terraform/aws-ecs/README.md) |
| [CLI quick scan](#cli-quick-scan) | one account, once, no stack | none | [Quick scan](quick-scan.md) |

## What runs

Every option except the quick scan runs the same default topology: **serve** (API, UI and MCP; scales
horizontally), exactly **one worker** (every background job lane, and the in-memory graph it rebuilds from
ClickHouse), a one-off **migrate** before each release, and the optional **scanner** for disk scans. With
no new settings, every platform keeps running this single-process topology.

The same image can also run as a split layout, each process choosing its job lanes with `GRAPH_LANES`
(`all`, `control`, `engine`, `sync`, `enrich`, `respond`): serve, two or more graph `engine` replicas with
an S3 snapshot for warm starts, one `control` process (the periodic schedule, the singleton lanes and River
leadership), and `sync`, `enrich` and `respond` workers. On `main` (in [Unreleased](../CHANGELOG.md), not
yet in a tagged release), the Helm chart (`engine.enabled`) and the ECS module (`engine_service_enabled`)
can run the engine replicas; extra `sync`, `enrich` or `respond` processes you run yourself. Neither ships a
separate service per pool or autoscaling: those are **planned** ([ROADMAP](../ROADMAP.md#next)). See
[Architecture and scaling](architecture-scaling.md) for the layouts and the settings that size each
process ([Sizing](../deploy/README.md#sizing)).

## Docker Compose

**For** trying Vulngraph on a laptop or a single VM, the bundled demo, and small evaluations. It is not a
production deployment: one host, no high availability, datastores on local volumes.

**Prerequisites.** Docker with Compose v2.24 or newer. No minimum machine size has been measured; CI
builds and starts the stack on a 4-CPU, 16 GB runner.

**Sizing.** The Compose stack sets no container limits. See
[`deploy/docker-compose`](../deploy/docker-compose/README.md) for what the containers ask for, and
[Sizing and benchmark evidence](performance/sizing.md) for what has been measured.

**Upgrades.** From a checkout, `git pull` and `docker compose up -d`; to run a published release, set
`GRAPH_VERSION` and add `docker-compose.release.yml`. Migrations run on every start, before serve and
the worker ([Upgrading](../deploy/docker-compose/README.md#upgrading)).

**Verifying the image.** Pin the digest in `GRAPH_VERSION` (`vX.Y.Z@sha256:<digest>`) after checking its
signature and provenance ([Verifying a release image](../deploy/README.md#verifying-a-release-image)).

**Links.** [Getting started](getting-started.md), [`deploy/docker-compose/README.md`](../deploy/docker-compose/README.md).

## Helm on Kubernetes

**For** production on a Kubernetes cluster you already operate, on any cloud or on-premises. The chart
can run Postgres and ClickHouse in the cluster or point at external ones.

**Prerequisites.** A Kubernetes cluster and Helm 3; an ingress or another way to end TLS in front of
serve; for production, the [hardened values overlay](../deploy/helm-values/hardened.yaml), which refuses
to render until every value only you know is set. Workload identity (EKS Pod Identity, IRSA, GCP
Workload Identity) for the collectors is recommended ([Cloud auth: OIDC](../deploy/README.md#cloud-auth-oidc)).

**Sizing.** The values that size a deployment (volume sizes, container limits, `graphEngine.memoryMB`) are
in [Sizing](../deploy/README.md#sizing); set the volume sizes before the first install.

**Upgrades.** Pull the chart at the new release and `helm upgrade`; migrations run in serve's `migrate`
init container before the new serve starts, and the worker waits for them
([Upgrading](../deploy/README.md#upgrading), [production checklist, step 11](production-checklist.md#11-upgrades)).

**Verifying the image.** Check the cosign signature and the GitHub build-provenance attestation, then set
`image.digest` ([Verifying a release image](../deploy/README.md#verifying-a-release-image)).

**Links.** [`deploy/README.md`](../deploy/README.md), [Production checklist](production-checklist.md),
[Security hardening](security-hardening.md).

## AWS ECS Fargate

**For** AWS teams that do not run Kubernetes. The [`aws-ecs` Terraform module](../deploy/terraform/aws-ecs/README.md)
is a reference deployment to read and adapt: an ECS cluster, two serve tasks behind an Application Load
Balancer, one worker task, a one-off migrate task, Secrets Manager secrets, log groups, read-only task
roles (or your own), and an optional private S3 bucket for graph snapshots.

**Prerequisites.** Terraform 1.5 or newer with the AWS provider 6.x; a VPC with private subnets in two
availability zones and a NAT gateway; managed Postgres and ClickHouse (ClickHouse Cloud, ClickHouse
Managed Postgres or Amazon RDS) set up as in [External datastores](../deploy/README.md#external-datastores)
and [ClickHouse Cloud and ClickHouse Managed Postgres](../deploy/README.md#clickhouse-cloud-and-clickhouse-managed-postgres);
an ACM certificate, or an internal load balancer behind something that ends TLS.

**Sizing.** The task-size variables and the Fargate list-price cost of the default sizes are in the
module's [Sizing](../deploy/terraform/aws-ecs/README.md#sizing) and
[Cost](../deploy/terraform/aws-ecs/README.md#cost) sections.

**Upgrades.** Set the new digest for the migrate task, run it, then move the services to the same
digest. serve rolls with no gap; the single worker is stopped before its replacement starts and rebuilds
the graph ([Upgrading](../deploy/terraform/aws-ecs/README.md#upgrading)).

**Verifying the image.** The module takes only a digest (`image_digest`). Run `cosign verify` and
`gh attestation verify` on it before `terraform apply`
([Verifying the image](../deploy/terraform/aws-ecs/README.md#verifying-the-image)).

**Links.** [Module README](../deploy/terraform/aws-ecs/README.md),
[AWS organization onboarding](onboarding-aws-org.md), [Production checklist](production-checklist.md).

## CLI quick scan

**For** checking one account from the command line, once, with nothing to run afterwards. `vulngraph
scan <provider>` runs one read-only sweep and prints the findings. There is no web UI, no history, no
graph across accounts and no MCP.

**Prerequisites.** Linux or macOS (AMD64 or ARM64) and read-only credentials for the account in the
environment. No Postgres, no ClickHouse, no LLM key; nothing is stored.

**Sizing.** None: it runs in one process on your machine for the length of the scan.

**Upgrades.** Run the installer again; `VULNGRAPH_VERSION=vX.Y.Z` pins a release.

**Verifying the binary.** The installer checks the binary's sha256 against the release's `checksums.txt`
and, when `cosign` is on your PATH, the signature on that file. The container image form
(`docker run --rm ghcr.io/vulngraph/vulngraph scan demo`) is verified like any release image.

**Links.** [Quick scan](quick-scan.md).
