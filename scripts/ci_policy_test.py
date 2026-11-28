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


def performance_policy_errors(ci, pipeline, trends):
    errors = []
    caller = re.search(r"^  pipeline-throughput:\n(.*?)(?=^  \w)", ci, re.M | re.S)
    if not caller or "    if: github.event_name == 'pull_request'\n" not in caller[1]:
        errors.append("performance caller must be PR-only")
    expected = "    if: github.event_name == 'pull_request' || github.event_name == 'workflow_dispatch'\n"
    if expected not in pipeline:
        errors.append("performance runner must be PR or manual")
    if re.search(r"^  (push|schedule):", pipeline + "\n" + trends, re.M):
        errors.append("performance must not run automatically after merge")
    if "  workflow_dispatch:" not in pipeline or "  workflow_dispatch:" not in trends:
        errors.append("manual measurements must remain available")
    return errors


class CIPolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ci = (WORKFLOWS / "ci.yaml").read_text()
        cls.pipeline = (WORKFLOWS / "pipeline-throughput.yaml").read_text()
        cls.trends = (WORKFLOWS / "performance-trends.yaml").read_text()
        aggregate = cls.ci.split("  required:\n", 1)[1]
        cls.jobs = re.search(r"needs: \[(.*?)\]", aggregate)[1].split(", ")
        cls.program = textwrap.dedent(aggregate.split("<<'PYCODE'\n", 1)[1].split("          PYCODE", 1)[0])
        cls.pr_only = {"migration-order", "docker-build", "pipeline-throughput"}

    def gate(self, event, change=None, program=None):
        results = {job: {"result": "skipped" if event != "pull_request" and job in self.pr_only else "success"} for job in self.jobs}
        if change:
            change(results)
        return subprocess.run(
            [sys.executable, "-c", program or self.program],
            env={**os.environ, "RESULTS": json.dumps(results), "EVENT_NAME": event},
            capture_output=True, text=True, check=False,
        )

    def test_actual_event_policy(self):
        self.assertEqual([], performance_policy_errors(self.ci, self.pipeline, self.trends))

    def test_policy_rejects_automatic_performance_regressions(self):
        mutations = [
            (self.ci.replace("  pipeline-throughput:\n    if: github.event_name == 'pull_request'\n", "  pipeline-throughput:\n"), self.pipeline, self.trends),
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
