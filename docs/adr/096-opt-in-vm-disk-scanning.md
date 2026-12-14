# ADR 096 — Opt-in VM disk scanning, and the one cloud write it needs

**Status:** accepted (2026-11-25), amended 2026-12-13 · amends ADR 034 (disk acquisition was deferred) and ADR 087
(no cloud mutation runs without a person)

## Context

ADR 034 deferred scanning VM disks and said a future change must ship a producer, a source and a
job together. ADR 087 says no state-changing action proceeds without a person, and CLAUDE.md
turns that into a rule: no cloud mutation runs as a River job.

Reading a VM's disk without an agent needs a snapshot, and creating a snapshot is a cloud write.
It is small: additive, tagged, ephemeral, and it touches no workload. It is still a write, so the
decision has to be explicit.

## Decision

1. **It is optional at every level.** `DISK_SCAN_ENABLED` is off by default and, when off, the
   chart renders no envelope key and no disk-scan variable (`TestChartDiskScanOffMeansOff`). Each
   connector has a mode, `off` (the zero value), `existing_snapshots` or `create_snapshots`. The
   cloud permissions are never part of the read-only role: the snapshot actions live in their own
   role and the read-only role's snapshot-read grant is a parameter that defaults to `false`. A
   missing permission is the state "not enabled", never an error and never clean.
2. **The admin opt-in is the standing approval for the one write.** Enabling `create_snapshots`
   is admin-only, needs a signed-in session (never an API key), needs a typed confirmation that
   names the cost and the permission, requires a disk-scan principal that differs from the
   collection and execution principals, and writes an audit row with before, after, role and
   actor. It is not routed through the executor: the executor refuses a run without a person on
   the request, and weakening that guard is a bigger change than a documented, tested exception.
3. **Two mutating calls, behind one chokepoint.** Only `internal/scanner/diskscan/snapshotter` may
   hold a mutating cloud client. It can create a snapshot carrying the `vulngraph-disk-scan` tag
   from the moment it exists and delete a snapshot that still carries it, after re-reading the
   live tags. Azure adds grant-read and revoke-read (a read URL, revoked on every path). A client
   is built only from an opt-in value that `diskscan.Authorize` returns for a connector whose mode
   and role allow it. `TestSnapshotMutationAllowlist` walks the tree and fails on any other
   mutating call; `TestMutatingClientsOnlyInSnapshotter` and `TestJobsNeverImportCloudMutators`
   keep the clients out of the jobs package. The executor guards (`TestOnlyHumanTransportsBuildExecutionRequests`
   and the policy gate tests) are unchanged.
3a. **Reading an existing snapshot is a separate, narrower grant.** On Azure it needs a time-limited
   read URL, so it has its own read opt-in that authorises only grant-read and revoke-read. AWS
   reads existing snapshots with read-only permissions and no opt-in.
4. **A snapshot is never left behind.** An intent row is written before the create call. The volume
   job deletes in a deferred cleanup on every path, with a fresh context. A sweeper lists by tag,
   independent of the database, and deletes anything past the TTL.
5. **The scanner pod parses untrusted disks and holds only what a run needs.** Disk contents are
   chosen by whoever controls the VM, so the readers (partition, ext4, XFS) run in the scanner
   pod, which has no master key. The worker decrypts the connector, takes only the disk-scan
   credentials and seals them into a per-run envelope bound to the run and the connector. On AWS
   those are short-lived STS credentials minted by the worker. The scanner reads connector mode only
   through a view, writes package lists to Postgres, and the worker's overlay turns them into
   assets and edges. The scanner's database grants are pinned exactly by a test.
6. **Unknown is never clean.** An unreadable, encrypted, unsupported or over-cap disk is a gap with
   `InventoryKnown=false`. The database refuses to store an unread disk as clean. Only boot
   volumes, Linux, ext4 and XFS, and only package databases and OS release files are read.
7. **A customer's own agent can supply the result instead.** An `inventory` API-key scope lets an
   agent submit a package list for an asset it names. The server decides whether the inventory is
   known (complete, fresh, resolvable to an advisory source), and the freshest known capture wins
   across SSM, OS Config, disk scan and that submission. Nothing in it can assert a finding.

## Consequences

- A deployment that never enables disk scanning is unchanged: no key, no variable, no job, no
  permission.
- The scanner pod, which held no secret, now holds the envelope key and expiring per-run
  credentials when the feature is on. The threat model records the residual blast radius.
- CLAUDE.md's jobs rule gains one bounded exception, pinned by tests.
- GCP reads existing snapshots only in a later change, and creating them there is not planned.
- Journals are not replayed, so a snapshot taken mid-write can show torn metadata. That reads as
  a gap, not a result.

## Amendment, 2026-12-13: an opt-in file walk for secrets and known malware

Decision 6 said only package databases and OS release files are read. That kept the disk scan to a
package inventory, which leaves a VM's own files (a `.env`, a key in a home directory, a dropped
binary) unread, while the image scan already searches every file of an image. This amendment lets a
disk scan read the root filesystem's files as well, behind its own switch.

1. **Separate switch.** `DISK_SCAN_CONTENTS` (chart: `config.diskScanContents`) is off by default and
   does nothing unless `DISK_SCAN_ENABLED` is on and the connector has opted in. It adds no cloud
   permission and no cloud write: it reads the same snapshot through the same read path.
2. **What is read.** The walk starts at the root filesystem the package scan chose and reads regular
   files only: it follows no symlink and leaves no filesystem. It does not enter kernel views,
   device nodes, the OS's own binary and library trees or package caches. The contents go through
   the image scan's own session (`internal/scanner/contentscan`), so the same bounds and the same
   rule pack apply: 1 MiB per file, 100,000 files, 200 hits and a 2 minute deadline, plus a
   block-read budget of its own so a large tree cannot cost the package inventory its budget.
3. **What is kept.** A rule, a path, a line and a fingerprint (the first 16 hex characters of the
   value's SHA-256) per secret, and the file's SHA-256 per malware match. Never a value. The result
   is written to `disk_scan_contents` by the scanner pod (its grants are pinned, and gain exactly that
   table) and read by the worker's sync overlay.
4. **Unknown is never clean.** A walk that stopped at a bound, could not list a directory or could
   not read a file is stored incomplete with its reason. A volume whose files were not read leaves
   the VM's keys absent. Only a complete walk with no hits is read-and-clean.
5. **Graph-native.** The overlay stamps `disk_secrets`, `disk_malware` and `disk_contents` on the
   VM. Each secret becomes an `exposed_secret` asset held by the VM through `holds_secret`, so it
   raises the VM's score like any credential in a workload's configuration and is answerable in the
   graph engine. The same VM-disk checks raise findings; none of them acts on the VM.
6. **Caches.** A cached result from before the switch was turned on carries no contents, so it is
   not replayed: the disk is read again. A changed-block reuse is allowed only when the base
   snapshot's walk exists, because the walk's reads are part of the touched extents the diff is
   compared with.
7. **Language packages.** The same walk reads the manifests of npm, PyPI and RubyGems packages
   and Go binaries (the image scan's classifier and parsers, with a 4 MiB manifest cap, 50,000
   packages and a 512 MiB Go probe budget). They become `package` assets joined to the VM by
   `runs_package` and are matched by the existing vulnerability sweep. `node_modules` is read for
   packages but not searched for secrets. The VM's `disk_language_packages` key is `complete`
   only for a complete walk with no package gap, and `incomplete` otherwise.
8. **Rule files.** `MALWARE_RULES_FILE` adds file rules in a documented YARA subset (pure Go,
   linear-time matching, one unsupported construct rejects the whole file). A match is a malware hit
   named `yara:<rule>` with the file's SHA-256; a rule file that cannot be used makes every scan
   incomplete. Images use it too.
9. **Docker images.** The walk skips the engine's `var/lib/docker`, but one file in it is read by
   path (regular file, no symlink, 4 MiB cap, 500 images): `image/overlay2/repositories.json`.
   Each entry with a registry digest becomes a `container_image` asset keyed by that digest and a
   `holds_image` edge from the VM. The image sweep scans its packages. The inventory edge is queryable without inheriting runtime exposure or risk. The list says what the engine holds, not what is running now. An image with no
   registry digest (built on the host or loaded from a file) cannot be pulled; it is counted in
   `image_gap` and the VM's `disk_container_images` key reads `incomplete`, never `complete`.
   Docker only: containerd, Podman and CRI-O stores are not read.

The scanner still parses untrusted disks without the master key, and the file walk adds no new
parser: it uses the ext4 and XFS readers the package scan already runs. What it adds is more bytes
of an attacker-controlled disk through a rule pack and an optional rule file, both made of RE2 expressions and bounded literals, which the image scan
already accepts; threat 27 records it.

Migration 00010 reclassifies historical VM disk-image edges and retains their
original observation timestamps. Run it with the older workers stopped so an
older producer cannot reintroduce a runtime-labelled disk observation. Deploy
the matching worker and let it publish the new graph before relying on the
distinction. The schema fingerprint invalidates earlier graph snapshots.
