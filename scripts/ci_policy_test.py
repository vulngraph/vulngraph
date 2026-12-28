"""Exercise the actual workflow aggregate, including intentional main skips."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import textwrap
import unittest


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def workflow_jobs(source):
    jobs = source.split("\njobs:\n", 1)[1]
    return dict(re.findall(r"^  ([a-z0-9-]+):\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", jobs, re.M | re.S))


def explicit_permissions(source, indent):
    """Read the literal block maps used here; fail on unsupported syntax."""
    match = re.search(rf"^{indent}permissions:([^\n]*)\n((?:{indent}  [^\n]*\n|\n)*)", source, re.M)
    if not match:
        return None
    if match[1].split("#", 1)[0].strip():
        raise ValueError("permissions must use an explicit block map")
    permissions = {}
    for line in match[2].splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        entry = re.fullmatch(r"([a-z-]+): (none|read|write)", line)
        if not entry or entry[1] in permissions:
            raise ValueError(f"unsupported or duplicate permission: {line}")
        permissions[entry[1]] = entry[2]
    return permissions


GREEN_MAIN_QUERY = "actions/workflows/ci.yaml/runs?head_sha=$GITHUB_SHA&event=push&branch=main&status=success"
ON_MAIN_QUERY = "compare/$GITHUB_SHA...$main"


def release_verification_errors(release):
    """A release reuses main's CI verdict instead of re-running the suite."""
    errors = []
    triggers = release.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    if re.search(r"^    branches:", triggers, re.M):
        errors.append("merging to main must not start a release")
    jobs = workflow_jobs(release)
    caller = jobs.get("verified", "")
    if re.search(r"^    uses: .*ci\.yaml", caller, re.M):
        errors.append("release must not re-run CI")
    if GREEN_MAIN_QUERY not in caller:
        errors.append("release must require a green main CI run on its commit")
    if ON_MAIN_QUERY not in caller:
        errors.append("release must require its commit to be on main")
    if explicit_permissions(caller, "    ") != {"contents": "read", "actions": "read"}:
        errors.append("verification must read only contents and actions")
    if not re.search(r"^    needs: verified\n", jobs.get("prepare", ""), re.M):
        errors.append("prepare must wait for verification")
    for job, body in jobs.items():
        if job != "verified" and not re.search(r"^    needs: ", body, re.M):
            errors.append(f"{job} starts before verification")
    # Releases are immutable once published: publish only after every asset is attached.
    if "gh release create" in release and "--draft " not in jobs.get("publish", ""):
        errors.append("the release must be created as a draft")
    attach = jobs.get("release-binaries", "")
    if attach.find("--draft=false") < attach.rfind("gh release upload"):
        errors.append("the release must be published after its assets are attached")
    return errors


QUEUE_ONLY_IF = "    if: github.event_name != 'pull_request'\n"


def performance_policy_errors(ci, pipeline, trends):
    """The soak gates the merge queue and every push to main, never a pull request."""
    errors = []
    caller = re.search(r"^  pipeline-throughput:\n(.*?)(?=^  \w)", ci, re.M | re.S)
    if not caller or QUEUE_ONLY_IF not in caller[1]:
        errors.append("performance caller must run in the merge queue and on main only")
    expected = "    if: github.event_name == 'merge_group' || github.event_name == 'push' || github.event_name == 'workflow_dispatch'\n"
    if expected not in pipeline:
        errors.append("performance runner must run for the merge queue, main or by hand")
    if "cancel-in-progress: false" not in pipeline or "github.sha" not in pipeline.split("\njobs:", 1)[0]:
        errors.append("performance runs must be grouped per commit and never cancelled")
    if re.search(r"^  (push|schedule|pull_request):", pipeline + "\n" + trends, re.M):
        errors.append("performance runs only through CI or by hand")
    if "  workflow_dispatch:" not in pipeline or "  workflow_dispatch:" not in trends:
        errors.append("manual measurements must remain available")
    return errors


SETUP_NODE = re.compile(
    r"^      - uses: actions/setup-node@[0-9a-f]{40} # v[0-9.]+\n        with:\n          node-version-file: \.tool-versions\n", re.M)
RUNS_NODE = re.compile(r"^ +(?:- )?run: .*\bnode ", re.M)


def node_pin_errors(workflows, tool_versions):
    """Every job that runs node selects the .tool-versions node with a SHA-pinned setup-node."""
    errors = []
    if not re.search(r"^nodejs \d+\.\d+\.\d+$", tool_versions, re.M):
        errors.append(".tool-versions has no exact nodejs version")
    for name, source in workflows.items():
        if re.search(r"^ +node-version:", source, re.M):
            errors.append(f"{name}: node-version instead of node-version-file")
        for job, body in workflow_jobs(source).items():
            uses = SETUP_NODE.search(body)
            runs = RUNS_NODE.search(body)
            if runs and not (uses and uses.start() < runs.start()):
                errors.append(f"{name} {job}: runs node without the pinned setup-node first")
    return errors


class CIPolicyTest(unittest.TestCase):
    def test_node_comes_from_tool_versions(self):
        workflows = {p.name: p.read_text() for p in WORKFLOWS.glob("*.yaml")}
        tool_versions = (WORKFLOWS.parents[1] / ".tool-versions").read_text()
        self.assertEqual([], node_pin_errors(workflows, tool_versions))
        setup = "      - uses: actions/setup-node@" + "a" * 40 + " # v7.1.0\n        with:\n          node-version-file: .tool-versions\n"
        job = "on: push\njobs:\n  t:\n    steps:\n%s      - run: node --test x.mjs\n"
        self.assertEqual([], node_pin_errors({"w": job % setup}, "nodejs 24.22.3\n"))
        self.assertEqual(["w t: runs node without the pinned setup-node first"], node_pin_errors({"w": job % ""}, "nodejs 24.22.3\n"))
        self.assertTrue(node_pin_errors({"w": job % setup.replace("a" * 40, "v7")}, "nodejs 24.22.3\n"))
        self.assertEqual([".tool-versions has no exact nodejs version"], node_pin_errors({}, "bun 1.4.5\n"))
        self.assertTrue(node_pin_errors({"w": job % setup + "          node-version: 24\n"}, "nodejs 24.22.3\n"))

    @classmethod
    def setUpClass(cls):
        cls.ci = (WORKFLOWS / "ci.yaml").read_text()
        cls.pipeline = (WORKFLOWS / "pipeline-throughput.yaml").read_text()
        cls.trends = (WORKFLOWS / "performance-trends.yaml").read_text()
        cls.release = (WORKFLOWS / "release.yaml").read_text()
        aggregate = cls.ci.split("  required:\n", 1)[1]
        cls.jobs = re.search(r"needs: \[(.*?)\]", aggregate)[1].split(", ")
        cls.program = textwrap.dedent(aggregate.split("<<'PYCODE'\n", 1)[1].split("          PYCODE", 1)[0])

    # The lanes, written out again so a change to the aggregate's sets is a
    # deliberate change here too.
    every_event = {"changes", "lint", "unit", "race", "generated", "guard-mutation", "secret-scan", "frontend", "helm", "docs"}
    pr_only = {"dependency-review", "migration-order"}
    queue_only = {"govulncheck", "integration", "invariants", "release-stack", "docker-build", "pipeline-throughput"}
    docs_blind = {"lint", "race", "frontend", "helm"}

    def test_release_reuses_main_ci_instead_of_rerunning_it(self):
        self.assertEqual([], release_verification_errors(self.release))
        self.assertEqual({"contents": "read"}, explicit_permissions(self.release, ""))

    def test_release_verification_rejects_regressions(self):
        cases = {
            "merging to main must not start a release": lambda r: r.replace("  push:\n    tags:", "  push:\n    branches: [main]\n    tags:"),
            "release must require a green main CI run on its commit": lambda r: r.replace("&status=success", ""),
            "release must require its commit to be on main": lambda r: r.replace(ON_MAIN_QUERY, "compare/x"),
            "verification must read only contents and actions": lambda r: r.replace("      actions: read\n", "      actions: write\n"),
            "prepare must wait for verification": lambda r: r.replace("    needs: verified\n", ""),
            "the release must be created as a draft": lambda r: r.replace(" --draft --verify-tag", " --verify-tag"),
            "the release must be published after its assets are attached": lambda r: r.replace(" --draft=false --latest", " --latest"),
        }
        for want, mutate in cases.items():
            changed = mutate(self.release)
            self.assertNotEqual(self.release, changed, want)
            self.assertIn(want, release_verification_errors(changed))

    def gate(self, event, change=None, program=None, guard_rows=None, guard_deferred=None, docs_only=False):
        """Run the aggregate over a run in which every job did what the event expects."""
        pull_request = event == "pull_request"
        results = {}
        for job in self.jobs:
            if job in self.pr_only:
                state = "success" if pull_request else "skipped"
            elif job in self.queue_only:
                state = "skipped" if pull_request else "success"
            else:
                state = "success"
            results[job] = {"result": state}
        if docs_only and pull_request:
            for job in self.docs_blind:
                results[job]["result"] = "skipped"
        if change:
            change(results)
        env = {**os.environ, "RESULTS": json.dumps(results), "EVENT_NAME": event}
        for key in ("DOCS_ONLY", "GUARD_ROWS", "GUARD_DEFERRED"):
            env.pop(key, None)
        if docs_only:
            env["DOCS_ONLY"] = "true"
        if guard_rows is not None:
            env["GUARD_ROWS"] = guard_rows
        if guard_deferred is not None:
            env["GUARD_DEFERRED"] = guard_deferred
        return subprocess.run(
            [sys.executable, "-c", program or self.program],
            env=env,
            capture_output=True, text=True, check=False,
        )

    def job_block(self, job):
        block = re.search(rf"^  {re.escape(job)}:\n(.*?)(?=^  [a-z0-9-]+:\n)", self.ci, re.M | re.S)
        self.assertIsNotNone(block, job)
        return block[1]

    def test_actual_event_policy(self):
        self.assertEqual([], performance_policy_errors(self.ci, self.pipeline, self.trends))

    def test_invariant_report_directory_exists_before_suite(self):
        job = self.job_block("invariants")
        self.assertIn('mkdir -p "$INVARIANT_REPORT_DIR"', job)
        self.assertIn("INVARIANT_REPORT_DIR:", job)
        self.assertLess(job.index('mkdir -p "$INVARIANT_REPORT_DIR"'), job.index("go test -tags=integration ./cmd/graph"))

    def test_policy_rejects_performance_regressions(self):
        runner_if = "    if: github.event_name == 'merge_group' || github.event_name == 'push' || github.event_name == 'workflow_dispatch'\n"
        mutations = [
            # The soak back on pull requests only, or off main.
            (self.ci.replace("  pipeline-throughput:\n" + QUEUE_ONLY_IF, "  pipeline-throughput:\n    if: github.event_name == 'pull_request'\n"), self.pipeline, self.trends),
            (self.ci, self.pipeline.replace(runner_if, "    if: github.event_name == 'merge_group' || github.event_name == 'workflow_dispatch'\n"), self.trends),
            (self.ci, self.pipeline.replace("cancel-in-progress: false", "cancel-in-progress: true"), self.trends),
            (self.ci, self.pipeline, self.trends.replace("on:\n", "on:\n  schedule:\n    - cron: '0 0 * * *'\n")),
        ]
        for i, sources in enumerate(mutations):
            with self.subTest(mutation=i):
                self.assertNotEqual((self.ci, self.pipeline, self.trends), sources)
                self.assertTrue(performance_policy_errors(*sources))

    def test_inventory_covers_every_aggregated_job(self):
        self.assertEqual(set(self.jobs), self.every_event | self.pr_only | self.queue_only)
        self.assertFalse(self.every_event & self.pr_only or self.every_event & self.queue_only or self.pr_only & self.queue_only)

    def test_applicable_jobs_pass(self):
        for event in ("pull_request", "push", "merge_group", "release", "workflow_dispatch"):
            with self.subTest(event=event):
                result = self.gate(event)
                self.assertEqual(0, result.returncode, result.stderr)

    def test_every_applicable_failure_cancellation_or_skip_fails(self):
        for event in ("pull_request", "merge_group", "push"):
            for job in self.jobs:
                if event == "pull_request" and job in self.queue_only:
                    continue
                if event != "pull_request" and job in self.pr_only:
                    continue
                for state in ("failure", "cancelled", "skipped"):
                    with self.subTest(event=event, job=job, state=state):
                        self.assertNotEqual(0, self.gate(event, lambda results: results[job].update(result=state)).returncode)

    def test_merge_queue_and_main_run_every_heavy_job(self):
        for event in ("merge_group", "push"):
            for job in self.queue_only:
                with self.subTest(event=event, job=job):
                    result = self.gate(event, lambda results: results[job].update(result="skipped"))
                    self.assertNotEqual(0, result.returncode)
                    self.assertIn(f"{job}: skipped (expected success)", result.stderr)

    def test_pull_request_stays_in_the_fast_lane(self):
        for job in self.queue_only:
            with self.subTest(job=job):
                self.assertNotEqual(0, self.gate("pull_request", lambda results: results[job].update(result="success")).returncode)

    def test_heavy_jobs_run_on_every_event_but_pull_request(self):
        for job in self.queue_only:
            with self.subTest(job=job):
                block = self.job_block(job)
                self.assertIn(QUEUE_ONLY_IF, block)
                # Waiting on the classifier would only delay the longest jobs.
                self.assertNotRegex(block, r"(?m)^    needs: ")

    def test_documentation_pull_request_may_skip_documentation_blind_jobs(self):
        self.assertEqual(0, self.gate("pull_request", docs_only=True).returncode)
        for job in self.docs_blind:
            with self.subTest(job=job):
                self.assertNotEqual(0, self.gate("pull_request", lambda results: results[job].update(result="skipped")).returncode)
                for state in ("failure", "cancelled"):
                    result = self.gate("pull_request", lambda results: results[job].update(result=state), docs_only=True)
                    self.assertNotEqual(0, result.returncode)
                block = self.job_block(job)
                self.assertIn("changes", re.search(r"^    needs: (.*)\n", block, re.M)[1])
                self.assertIn("needs.changes.outputs.docs_only != 'true'", block)

    def test_documentation_only_never_skips_anything_in_the_queue_or_on_main(self):
        for event in ("merge_group", "push"):
            for job in self.docs_blind:
                with self.subTest(event=event, job=job):
                    result = self.gate(event, lambda results: results[job].update(result="skipped"), docs_only=True)
                    self.assertNotEqual(0, result.returncode)

    def test_documentation_only_still_requires_every_other_job(self):
        for job in self.jobs:
            if job in self.docs_blind or job in self.queue_only:
                continue
            for state in ("failure", "cancelled", "skipped"):
                with self.subTest(job=job, state=state):
                    result = self.gate("pull_request", lambda results: results[job].update(result=state), docs_only=True)
                    self.assertNotEqual(0, result.returncode)

    def test_guard_audit_skip_is_accepted_only_on_a_pull_request_whose_plan_says_so(self):
        skipped = lambda results: results["guard-mutation"].update(result="skipped")
        self.assertEqual(0, self.gate("pull_request", skipped, guard_rows="0").returncode)
        self.assertEqual(0, self.gate("pull_request", skipped, guard_rows="640", guard_deferred="true").returncode)
        self.assertNotEqual(0, self.gate("pull_request", skipped, guard_rows="12", guard_deferred="false").returncode)
        self.assertNotEqual(0, self.gate("pull_request", skipped).returncode)
        for event in ("merge_group", "push"):
            with self.subTest(event=event):
                self.assertNotEqual(0, self.gate(event, skipped, guard_rows="0").returncode)
                self.assertNotEqual(0, self.gate(event, skipped, guard_rows="640", guard_deferred="true").returncode)
        for state in ("success", "failure", "cancelled"):
            with self.subTest(state=state):
                result = self.gate("pull_request", lambda results: results["guard-mutation"].update(result=state), guard_rows="0")
                self.assertNotEqual(0, result.returncode)
                result = self.gate("pull_request", lambda results: results["guard-mutation"].update(result=state), guard_deferred="true")
                self.assertNotEqual(0, result.returncode)
        self.assertNotEqual(0, self.gate("pull_request", lambda results: results["unit"].update(result="skipped"), guard_rows="0").returncode)

    def test_guard_audit_defers_only_on_a_pull_request(self):
        changes = self.job_block("changes")
        self.assertIn('if [ "$EVENT_NAME" = "pull_request" ] && grep -qxF \'run=^TestGuardsBite$\'', changes)
        self.assertIn("needs.changes.outputs.guard_deferred != 'true'", self.job_block("guard-mutation"))

    def test_missing_job_fails(self):
        for event in ("pull_request", "merge_group"):
            with self.subTest(event=event):
                self.assertNotEqual(0, self.gate(event, lambda results: results.pop("pipeline-throughput")).returncode)


if __name__ == "__main__":
    unittest.main()
