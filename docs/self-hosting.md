# Self-hosting

Vulngraph is one image (`ghcr.io/vulngraph/vulngraph`) plus Postgres and ClickHouse. Every platform
below runs the same roles from that image; they differ in what starts the processes and where the
datastores live. Start with one worker, and split it later without reinstalling. What these layouts
cannot do yet is listed under [Deployment layouts](known-limitations.md#deployment-layouts).

**Pools and the engine split need an image built from `main`** (`image.tag: edge`, or a digest of an
`edge` build) until release 0.1.8: 0.1.7 and older do not read `GRAPH_LANES`, so every process would run
every lane.

## Roles

| role | command | what it does |
|---|---|---|
| migrate | `graph migrate` | applies the schema, then exits; runs before every upgrade |
| serve | `graph serve` | UI, API and MCP; holds no graph, so it scales out |
| worker | `graph worker` | background jobs on the lanes in `GRAPH_LANES` (unset: every lane), and the in-memory graph when `GRAPH_RPC_PORT` is set |
| scanner | `graph scanner` | optional isolated disk reader with its own datastore users and no app secret ([Credential isolation](security-hardening.md#credential-isolation)) |

A split layout runs several `graph worker` processes, each on its own lanes
([Lanes](architecture-scaling.md#lanes)):

- **control**: the singleton lanes, the periodic schedule and River leadership. Exactly one Deployment,
  service or unit holds it.
- **engine**: the graph lane, on the process that holds the graph: the worker, or two or more engine
  replicas that each build their own copy.
- **pools**: `sync` (which also takes `advisories`), `enrich`, `reenrich_bulk` (the re-score wave) and
  `respond`, each on processes of its own. Every lane must have a consumer somewhere.

What each process needs:

| process | settings |
|---|---|
| migrate, serve, every worker | `DATABASE_URL`, `CLICKHOUSE_URL`, `GRAPH_SECRET_KEY` |
| migrate | `CLICKHOUSE_URL` as the `graph_migrate` user, which owns the schema |
| serve | `ADDR`; `GRAPH_RPC_URL` and `GRAPH_RPC_SECRET` to reach the graph (`GRAPH_HEALTH_URL` optional) |
| worker or engine holding the graph | `GRAPH_RPC_PORT`, `GRAPH_RPC_SECRET`, a writable `GRAPH_SNAPSHOT_PATH`; an engine replica also `GRAPH_LANES=engine`; `GRAPH_MEMORY_MB` has a default |
| worker or pool without the graph | `GRAPH_LANES`; `GRAPH_RPC_URL` and `GRAPH_RPC_SECRET` to read the graph; no `GRAPH_RPC_PORT` |

Every process needs a writable `HOME` and `/tmp`, and a finite memory limit: the worker sizes its own
budget from its cgroup limit ([ADR 071](adr/071-worker-memory-budget.md)). The full list of settings is in
the [configuration reference](configuration.md).

**Upgrade order, everywhere.** Run `migrate` once with the new image, then move serve and the workers
to it. Workers, engine replicas and pools wait for the migrations on their own and start once they have
run; serve does not wait, so start it after `migrate` has exited.

**Split order, everywhere.** Lanes are read by the binary, so the image that knows a lane goes out first;
name the lane in `GRAPH_LANES` (or turn on a pool) in a later rollout.

## Single server (Docker Compose)

**What runs.** `deploy/docker-compose` starts Postgres, ClickHouse, a one-off `migrate`, `serve` on
loopback port 8080 and one `worker` with every lane and the graph. Secrets are generated on the first
start.

**Settings.** `app.env` is passed to `serve` and `worker` (any setting from the
[configuration reference](configuration.md)); `.env` holds `GRAPH_VERSION` for a published release.
[`deploy/docker-compose/README.md`](../deploy/docker-compose/README.md) has the details.

**Split later.** Compose is the one-process layout. To split, move to Helm, ECS or the VM layout below with
external datastores.

**Upgrade.** Set the new `GRAPH_VERSION`, then `docker compose pull` and `docker compose up -d` with
`docker-compose.release.yml`; `migrate` runs before `serve` and `worker` start
([Running a published release](../deploy/docker-compose/README.md#running-a-published-release)).

## Kubernetes (Helm)

**What runs.** The chart in `deploy/helm-chart/graph` runs serve, one worker holding the graph (its
snapshot on a PVC), a migrate init container on serve, the optional scanner, and in-cluster Postgres and
ClickHouse unless you point it at external ones ([`deploy/README.md`](../deploy/README.md)).

**Engine split.** `engine.enabled: true` adds a `graph-engine` Deployment of replicas that each hold the
graph, with readiness-gated rollouts; the worker then reads it over the RPC and may run more than one
replica. For warm starts, give the engine pods an S3 snapshot bucket
([Graph snapshot in S3](../deploy/README.md#graph-snapshot-in-s3)).

**Pools.** `pools` adds a Deployment per pool, and the worker keeps the lanes no pool takes:

```yaml
image:
  tag: edge   # until 0.1.8; then leave it empty and the image follows the chart
engine:
  enabled: true
pools:
  sync:    { enabled: true }
  enrich:  { enabled: true }
  rescore: { enabled: true }   # reenrich_bulk, prefers spot nodes
  respond: { enabled: true, env: [{ name: GRAPH_RESPOND_WORKERS, value: "2" }] }
```

Each pool takes `lanes`, `replicas`, `resources`, `env`, `nodeSelector`, `tolerations`, `affinity` and
`spot` (`avoid`, `prefer` or `allow`). The render refuses a layout with two `control` holders, one preset
in two pools, a pool with no replicas, or a lane nobody consumes
([Worker pools](../deploy/README.md#worker-pools)).

**Upgrade.** Pull the chart at the new release and `helm upgrade`; the image follows the chart's
`appVersion`, and serve's init container migrates before the new serve starts. Turn on `engine.enabled` or
a pool in a separate `helm upgrade` after the image that knows the lanes is running; the render refuses
either on an image below 0.1.8 (`image.tag`, or the chart's `appVersion` when it is unset).

## AWS ECS (Terraform module)

**What runs.** `deploy/terraform/aws-ecs` runs serve behind an ALB, one worker task holding the graph,
a one-off migrate task definition, Secrets Manager secrets and log groups. Postgres and ClickHouse are
yours ([module README](../deploy/terraform/aws-ecs/README.md)).

**Engine split.** `engine_service_enabled = true` adds an engine service of two or more tasks, published
on Service Connect as `graph-engine-internal`; `graph_snapshot_bucket_enabled = true` gives them S3 warm
starts ([Replicated graph engine](../deploy/terraform/aws-ecs/README.md#replicated-graph-engine-optional)).

**Pools and Spot.** `pools` adds a service per pool, each with a capacity provider strategy:
`on_demand_base` tasks on Fargate, the rest on Fargate Spot by `spot_weight`.

```hcl
  engine_service_enabled = true
  pools = {
    sync    = { lanes = ["sync"], desired_count = 2, on_demand_base = 1, spot_weight = 1 }
    enrich  = { lanes = ["enrich"], desired_count = 2, on_demand_base = 1, spot_weight = 1 }
    rescore = { lanes = ["reenrich_bulk"], spot_weight = 1 }
    respond = { lanes = ["respond"], environment = { GRAPH_RESPOND_WORKERS = "2" } }
  }
```

Keep `control` and `respond` on Fargate: a Spot interruption stops the task, and its jobs are retried
([Worker pools](../deploy/terraform/aws-ecs/README.md#worker-pools-optional)).

**Upgrade.** Set `migrate_image_digest` to the new digest and run the migrate task, then move
`image_digest`. The module pins a digest and cannot check that it knows the lanes: move the image to an
`edge` build (or 0.1.8 or later) in one apply and add the engine service or pools in the next.

## EC2 or any VM

**What runs.** Either Compose on the VM, with `DATABASE_URL` and `CLICKHOUSE_URL` pointing at your
datastores, or one systemd unit per role running the image. Run the image rather than a bare binary:
the worker reads its memory limit from `/sys/fs/cgroup/memory.max`, which a container sees as its own
limit and a host process does not, and without it the worker holds all work back as `unknown`
capacity. The release tarballs are the CLI and carry no web UI.

**Settings.** Put the shared settings in `/etc/vulngraph/app.env` (mode 0600, owned by root):
`DATABASE_URL` and `CLICKHOUSE_URL` for the `graph` users
([Datastore users](../deploy/README.md#datastore-users)), `GRAPH_SECRET_KEY`
(`openssl rand -base64 32`; keep a copy, it decrypts stored connector credentials), `GRAPH_RPC_SECRET`
(`openssl rand -hex 32`, the same on every host) and anything else from the configuration reference.
`migrate.env` is the same with the `graph_migrate` ClickHouse user, and `version.env` holds `VERSION`,
the memory limits and `WORKER_LANES`, the worker's `GRAPH_LANES`: empty means every lane. `10.0.1.10` below stands for the worker's private address: publish the RPC port
only there, and let only the app hosts reach it.

Migrate is a one-shot unit you run by hand before an upgrade; no other unit depends on it:

```ini
# /etc/systemd/system/vulngraph-migrate.service
[Unit]
Description=Vulngraph schema migration
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile=/etc/vulngraph/version.env
ExecStartPre=-/usr/bin/docker rm -f vulngraph-migrate
ExecStart=/usr/bin/docker run --rm --name vulngraph-migrate --env-file /etc/vulngraph/migrate.env \
  ghcr.io/vulngraph/vulngraph:${VERSION} migrate
```

serve, the worker that holds the graph and the control lanes, and a template unit for pools
(`vulngraph-pool@sync`, `vulngraph-pool@enrich`, `vulngraph-pool@reenrich_bulk`,
`vulngraph-pool@respond`):

```ini
# /etc/systemd/system/vulngraph-serve.service
[Unit]
Description=Vulngraph serve
Requires=docker.service
After=docker.service

[Service]
EnvironmentFile=/etc/vulngraph/version.env
ExecStartPre=-/usr/bin/docker rm -f vulngraph-serve
ExecStart=/usr/bin/docker run --rm --name vulngraph-serve --env-file /etc/vulngraph/app.env \
  -e ADDR=:8080 -e GRAPH_RPC_URL=http://10.0.1.10:8090 \
  -p 127.0.0.1:8080:8080 --memory ${SERVE_MEMORY} ghcr.io/vulngraph/vulngraph:${VERSION} serve
ExecStop=/usr/bin/docker stop vulngraph-serve
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```ini
# /etc/systemd/system/vulngraph-worker.service
[Unit]
Description=Vulngraph worker (control and the graph)
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/vulngraph/version.env
ExecStartPre=-/usr/bin/docker rm -f vulngraph-worker
ExecStart=/usr/bin/docker run --rm --name vulngraph-worker --env-file /etc/vulngraph/app.env \
  -e GRAPH_LANES=${WORKER_LANES} -e GRAPH_RPC_PORT=8090 \
  -e GRAPH_SNAPSHOT_PATH=/data/graph/snapshot.gz -v vulngraph-graph:/data/graph \
  -p 10.0.1.10:8090:8090 --memory ${WORKER_MEMORY} --stop-timeout 50 \
  ghcr.io/vulngraph/vulngraph:${VERSION} worker
ExecStop=/usr/bin/docker stop vulngraph-worker
TimeoutStopSec=60
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```ini
# /etc/systemd/system/vulngraph-pool@.service
[Unit]
Description=Vulngraph worker pool %i
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/vulngraph/version.env
ExecStartPre=-/usr/bin/docker rm -f vulngraph-pool-%i
ExecStart=/usr/bin/docker run --rm --name vulngraph-pool-%i --env-file /etc/vulngraph/app.env \
  -e GRAPH_LANES=%i -e GRAPH_RPC_URL=http://10.0.1.10:8090 \
  --memory ${POOL_MEMORY} --stop-timeout 50 ghcr.io/vulngraph/vulngraph:${VERSION} worker
ExecStop=/usr/bin/docker stop vulngraph-pool-%i
TimeoutStopSec=60
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

**Split later.** With one worker, leave `WORKER_LANES` empty (every lane) and start no pools. To split, set
`WORKER_LANES` to `control,engine` plus every preset no pool takes, then
`systemctl enable --now vulngraph-pool@sync` and the others. Pools can run on other VMs as long as they
reach the worker's RPC port and the datastores. Keep one graph holder on VMs unless you put a
readiness-aware front end before engine replicas
([Deployment layouts](known-limitations.md#deployment-layouts)).

**Upgrade.** Set the new `VERSION` and run `systemctl start vulngraph-migrate` once, on one host; it
returns when the migrations are done. Then restart serve, the worker and the pools on every host. The
workers and pools would also wait for the migrations if they started first; serve would not. When you
add a lane, restart everything on the new image first and change `WORKER_LANES` and the pools after.
