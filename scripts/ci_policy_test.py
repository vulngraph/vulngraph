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


def performance_policy_errors(ci, pipeline, trends):
    errors = []
    caller = re.search(r"^  pipeline-throughput:\n(.*?)(?=^  \w)", ci, re.M | re.S)
    if not caller or not re.search(r"^    if: github\.event_name == 'pull_request'( && .*)?\n", caller[1], re.M):
        errors.append("performance caller must be PR-only")
    expected = "    if: github.event_name == 'pull_request' || github.event_name == 'workflow_dispatch'\n"
    if expected not in pipeline:
        errors.append("performance runner must be PR or manual")
    if re.search(r"^  (push|schedule):", pipeline + "\n" + trends, re.M):
        errors.append("performance must not run automatically after merge")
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
        cls.pr_only = {"dependency-review", "migration-order", "docker-build", "pipeline-throughput"}

    skippable = {"race", "govulncheck", "frontend", "integration", "release-stack", "helm", "docker-build", "pipeline-throughput"}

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

    def gate(self, event, change=None, program=None, skip_heavy=False, guard_rows=None, docs_only=False):
        results = {job: {"result": "skipped" if event != "pull_request" and job in self.pr_only else "success"} for job in self.jobs}
        if skip_heavy:
            for job in self.skippable:
                results[job]["result"] = "skipped"
        if change:
            change(results)
        env = {**os.environ, "RESULTS": json.dumps(results), "EVENT_NAME": event}
        env.pop("SKIP_HEAVY", None)
        env.pop("GUARD_ROWS", None)
        env.pop("DOCS_ONLY", None)
        if docs_only:
            env["DOCS_ONLY"] = "true"
        if guard_rows is not None:
            env["GUARD_ROWS"] = guard_rows
        if skip_heavy:
            env["SKIP_HEAVY"] = "true"
        return subprocess.run(
            [sys.executable, "-c", program or self.program],
            env=env,
            capture_output=True, text=True, check=False,
        )

    def test_actual_event_policy(self):
        self.assertEqual([], performance_policy_errors(self.ci, self.pipeline, self.trends))

    def test_policy_rejects_automatic_performance_regressions(self):
        mutations = [
            (re.sub(r"(?m)^(  pipeline-throughput:\n(?:    needs: .*\n)?)    if: .*\n", r"\1", self.ci), self.pipeline, self.trends),
            (self.ci, self.pipeline.replace("    if: github.event_name == 'pull_request' || github.event_name == 'workflow_dispatch'\n", ""), self.trends),
            (self.ci, self.pipeline, self.trends.replace("on:\n", "on:\n  schedule:\n    - cron: '0 0 * * *'\n")),
        ]
        for sources in mutations:
            with self.subTest(sources=sources):
                self.assertTrue(performance_policy_errors(*sources))

    def test_applicable_jobs_pass(self):
        for event in ("pull_request", "push", "merge_group", "release", "workflow_dispatch"):
            with self.subTest(event=event):
                result = self.gate(event)
                self.assertEqual(0, result.returncode, result.stderr)

    def test_every_applicable_failure_cancellation_or_skip_fails(self):
        for event in ("pull_request", "push"):
            for job in self.jobs:
                if event != "pull_request" and job in self.pr_only:
                    continue
                for state in ("failure", "cancelled", "skipped"):
                    with self.subTest(event=event, job=job, state=state):
                        self.assertNotEqual(0, self.gate(event, lambda results: results[job].update(result=state)).returncode)

    def test_skip_heavy_pull_request_may_skip_heavy_jobs(self):
        result = self.gate("pull_request", skip_heavy=True)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_skip_heavy_merge_group_may_skip_heavy_jobs(self):
        result = self.gate("merge_group", skip_heavy=True)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_skip_heavy_still_requires_every_other_job(self):
        for job in self.jobs:
            if job in self.skippable:
                continue
            for state in ("failure", "cancelled", "skipped"):
                with self.subTest(job=job, state=state):
                    result = self.gate("pull_request", lambda results: results[job].update(result=state), skip_heavy=True)
                    self.assertNotEqual(0, result.returncode)

    def test_skip_heavy_still_fails_a_skippable_job_that_failed(self):
        for job in self.skippable:
            for state in ("failure", "cancelled"):
                with self.subTest(job=job, state=state):
                    result = self.gate("pull_request", lambda results: results[job].update(result=state), skip_heavy=True)
                    self.assertNotEqual(0, result.returncode)

    def test_code_pull_request_cannot_skip_heavy_jobs(self):
        for job in self.skippable:
            with self.subTest(job=job):
                result = self.gate("pull_request", lambda results: results[job].update(result="skipped"))
                self.assertNotEqual(0, result.returncode)

    def test_every_skippable_job_depends_on_the_classifier(self):
        for job in self.skippable:
            block = re.search(rf"^  {re.escape(job)}:\n(.*?)(?=^  [a-z0-9-]+:\n)", self.ci, re.M | re.S)
            self.assertIsNotNone(block, job)
            self.assertIn("changes", re.search(r"^    needs: (.*)\n", block[1], re.M)[1], job)
            self.assertIn("needs.changes.outputs.skip_heavy != 'true'", block[1], job)

    def test_no_selected_guard_row_skips_only_the_audit(self):
        skipped = lambda results: results["guard-mutation"].update(result="skipped")
        self.assertEqual(0, self.gate("pull_request", skipped, guard_rows="0").returncode)
        self.assertNotEqual(0, self.gate("pull_request", skipped, guard_rows="12").returncode)
        self.assertNotEqual(0, self.gate("pull_request", skipped).returncode)
        for state in ("success", "failure", "cancelled"):
            with self.subTest(state=state):
                result = self.gate("pull_request", lambda results: results["guard-mutation"].update(result=state), guard_rows="0")
                self.assertNotEqual(0, result.returncode)
        self.assertNotEqual(0, self.gate("pull_request", lambda results: results["unit"].update(result="skipped"), guard_rows="0").returncode)

    def test_only_a_documentation_change_may_skip_lint(self):
        skipped = lambda results: results["lint"].update(result="skipped")
        self.assertEqual(0, self.gate("pull_request", skipped, docs_only=True).returncode)
        self.assertNotEqual(0, self.gate("pull_request", skipped).returncode)
        self.assertNotEqual(0, self.gate("merge_group", skipped, skip_heavy=True).returncode)
        failed = lambda results: results["lint"].update(result="failure")
        self.assertNotEqual(0, self.gate("pull_request", failed, docs_only=True).returncode)

    def test_lint_depends_on_the_classifier(self):
        block = re.search(r"^  lint:\n(.*?)(?=^  [a-z0-9-]+:\n)", self.ci, re.M | re.S)[1]
        self.assertIn("needs.changes.outputs.docs_only != 'true'", block)

    def test_missing_job_and_unexpected_main_performance_fail(self):
        self.assertNotEqual(0, self.gate("pull_request", lambda results: results.pop("pipeline-throughput")).returncode)
        self.assertNotEqual(0, self.gate("push", lambda results: results["pipeline-throughput"].update(result="success")).returncode)

    def test_old_aggregate_rejects_intentional_skip(self):
        old = self.program.replace("required = {", 'required = {"pipeline-throughput", ').replace('"docker-build", "pipeline-throughput"}', '"docker-build"}')
        result = self.gate("push", program=old)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("pipeline-throughput: skipped (expected success)", result.stderr)


if __name__ == "__main__":
    unittest.main()
