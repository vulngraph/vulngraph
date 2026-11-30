#!/usr/bin/env python3
"""Run bounded regressions before a dense-estate performance experiment."""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time


CASES = {
    ("unit", "capacity", "./internal/worklimit"): [
        "TestIdleReclaimRequiresKnownMemoryPressure",
        "TestIdleReclaimWaitsForActualCallbackReturn",
        "TestIdleReclaimOncePerEpisodeAndCooldown",
        "TestIdleReclaimRetainsExclusionUntilHookReturns",
        "TestIdleReclaimPreservesGraphHeadroomRefusal",
        "TestAdmissionDeadlineDefersButExecutionDeadlineDoesNot",
    ],
    ("unit", "enrichment", "./internal/jobs"): [
        "TestBatchWorkerRetriesUnfinishedCacheAndTails",
        "TestBatchCompletionPreservesAlertAndConcurrentInvalidation",
        "TestEnrichmentAdmissionKeepsCommittedPrefixUnderPressure",
        "TestEnrichmentAdmissionBoundsBytesAndKeepsRawCursor",
        "TestEnrichmentAdmissionDoesNotRetryOtherErrorsOrCancellation",
        "TestEnrichSweepProgressResumesAcrossWorkersAndWraps",
        "TestEnrichSweepProgressFailuresDoNotSkipAdmission",
        "TestSweepCheckUsesExistingFreshnessInputs",
        "TestSweepCheckBoundsErrorsAndGraphContext",
        "TestSweepCheckDirtyRowsAreRehydratedBeforeScoring",
        "TestEnrichSweepPeriodicOffsetsStartupOnly",
    ],
    ("unit", "queries", "./internal/app/finding"): [
        "TestRoutingHaving",
        "TestListKeysQuery_RoutingFiltersPruneInsideEnrichment",
    ],
    ("store", "capacity", "./internal/jobs"): [
        "TestCapacityGraphAdmissionDeadlineDoesNotSpendRiverAttempt",
        "TestEnrichPeriodicStartupDelayAndRecurringSingleton",
    ],
    ("store", "enrichment", "./internal/app/enrichcache"): [
        "TestBatchCacheConditionalBeginAndCompletion",
        "TestBatchCacheMissingInsertRaceDoesNotOverwrite",
    ],
    ("store", "enrichment", "./internal/jobs"): [
        "TestDriftPrecheckPreservesPendingAndFailedCheckpoint",
        "TestEnrichBatchQueuePreservesPriorityUniquenessAndCapacity",
    ],
    ("store", "queries", "./internal/app/finding"): [
        "TestEnrichmentCheckPageLatestProjection",
        "TestEnrichmentCheckPageBoundsAndRawProgress",
        "TestSweepCandidatesWideKeysKeepPrefixAndEOF",
        "TestSweepCandidatesSkipOnlyAbsentPhysicalSeverity",
        "TestRankedPageLatestPrefixAndFallback",
        "TestResolutionCandidatesLatestLifecycle",
    ],
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def snapshot(repo):
    names = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=repo
    ).decode().split("\0")
    return {name: sha(repo / name) for name in sorted(set(names)) if name and (repo / name).is_file()}


def check_events(path, required):
    passed, skipped, failed, packages = set(), [], [], set()
    for line in path.read_text().splitlines():
        event = json.loads(line)
        action, test = event.get("Action"), event.get("Test")
        if action == "pass":
            (passed if test else packages).add(test or event.get("Package"))
        elif action in ("skip", "fail"):
            (skipped if action == "skip" else failed).append(test or event.get("Package"))
    missing = sorted(set(required) - passed)
    return {"passed": not missing and not skipped and not failed and bool(packages),
            "missing": missing, "skipped": skipped, "failed": failed,
            "tests_passed": len(passed), "packages_passed": sorted(packages)}


def run_bounded(command, repo, env, log, timeout):
    started = time.monotonic()
    timed_out = False
    with log.open("wb") as output:
        process = subprocess.Popen(command, cwd=repo, env=env, stdout=output,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGKILL)
            code = process.wait()
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
    return {"returncode": code, "timed_out": timed_out, "seconds": time.monotonic() - started}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("--layer", choices=["unit", "store"], default="unit")
    parser.add_argument("--area", choices=["all", "capacity", "enrichment", "queries"], default="all")
    parser.add_argument("--out", type=pathlib.Path)
    parser.add_argument("--timeout", type=int, default=180, help="Wall seconds per group, including build; not an SLA")
    parser.add_argument("--run", action="store_true", help="Execute; otherwise print the selected plan")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 600:
        parser.error("timeout must be 1..600 seconds")
    repo = args.repo.resolve()
    groups = []
    for (layer, area, package), tests in CASES.items():
        if layer != args.layer or args.area not in ("all", area):
            continue
        names = set()
        for source in (repo / package).glob("*_test.go"):
            names.update(re.findall(r"^func (Test\w+)\(", source.read_text(), re.M))
        if missing := set(tests) - names:
            parser.error("missing regression(s): " + ", ".join(sorted(missing)))
        command = ["go", "test", "-json", "-count=1", "-race", "-timeout=" + str(args.timeout) + "s"]
        if layer == "store":
            command.append("-tags=integration")
        command += [package, "-run=^(" + "|".join(tests) + ")$"]
        groups.append({"area": area, "package": package, "tests": tests, "command": command})
    if not args.run:
        print(json.dumps(groups, indent=2))
        return 0
    if args.layer == "store":
        required = ["TEST_DATABASE_URL", "TEST_CLICKHOUSE_URL", "TEST_CLICKHOUSE_ADMIN_URL"]
        if os.environ.get("DENSE_FEEDBACK_ISOLATED") != "1" or any(not os.environ.get(k) for k in required):
            parser.error("store tests require DENSE_FEEDBACK_ISOLATED=1 and all three TEST_* URLs for disposable stores")
        # Existing jobs fixtures also use this literal DSN. Do not imply that
        # setting an arbitrary TEST_DATABASE_URL redirects every selected test.
        legacy_dsn = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"
        if sys.platform != "linux" or os.environ["TEST_DATABASE_URL"] != legacy_dsn:
            parser.error("store layer must run in an isolated Linux network namespace with disposable Postgres at the legacy localhost DSN")
    if args.out is None:
        parser.error("--out must name a fresh directory outside the repository")
    out = args.out.resolve()
    if out == repo or repo in out.parents or out.exists():
        parser.error("output must be fresh and outside the repository")
    out.mkdir(parents=True)
    env = dict(os.environ, GOTOOLCHAIN="go1.26.11", GOMAXPROCS="2")
    report = {"at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "layer": args.layer,
              "area": args.area, "scope": "Focused regressions only; no throughput, capacity, or full-estate acceptance",
              "passed": False, "groups": [], "error": None}
    before = snapshot(repo)
    (out / "source.json").write_text(json.dumps(before, indent=2) + "\n")
    report["source_manifest_sha256"] = sha(out / "source.json")
    try:
        version = subprocess.check_output(["go", "version"], cwd=repo, env=env, text=True, timeout=30).strip()
        report["toolchain"] = version
        if not version.startswith("go version go1.26.11 "):
            raise RuntimeError("unexpected Go toolchain")
        for index, group in enumerate(groups):
            log = out / (str(index) + "-" + group["area"] + ".jsonl")
            result = dict(group, **run_bounded(group["command"], repo, env, log, args.timeout))
            result["log_sha256"] = sha(log)
            result["passed"] = False
            report["groups"].append(result)
            if result["returncode"] != 0:
                break
            result.update(check_events(log, group["tests"]))
            if not result["passed"]:
                break
        report["passed"] = len(report["groups"]) == len(groups) and all(g["passed"] for g in report["groups"])
    except Exception as error:
        report["error"] = type(error).__name__ + ": " + str(error)
    finally:
        after = snapshot(repo)
        report["source_changed"] = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
        report["passed"] &= not report["source_changed"] and report["error"] is None
        (out / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"passed": report["passed"], "result": str(out / "result.json")}))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
