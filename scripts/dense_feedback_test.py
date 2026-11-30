"""Prevent empty/skipped test selection from certifying a feedback pass."""
import importlib.util
import json
import os
import pathlib
import sys
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("feedback", pathlib.Path(__file__).with_name("check-dense-feedback.py"))
feedback = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feedback)


class FeedbackTests(unittest.TestCase):
    def assess(self, events, required=("TestRequired",)):
        with tempfile.TemporaryDirectory() as directory:
            log = pathlib.Path(directory) / "events.jsonl"
            log.write_text("".join(json.dumps(e) + "\n" for e in events))
            return feedback.check_events(log, required)

    def test_requires_actual_named_test_and_package_completion(self):
        test = {"Action": "pass", "Test": "TestRequired", "Package": "p"}
        package = {"Action": "pass", "Package": "p"}
        self.assertTrue(self.assess([test, package])["passed"])
        self.assertFalse(self.assess([test])["passed"])
        self.assertFalse(self.assess([package])["passed"])
        self.assertFalse(self.assess([])["passed"])

    def test_skipped_subtest_is_not_a_pass(self):
        result = self.assess([
            {"Action": "skip", "Test": "TestRequired/database"},
            {"Action": "pass", "Test": "TestRequired"},
            {"Action": "pass", "Package": "p"},
        ])
        self.assertFalse(result["passed"])
        self.assertEqual(["TestRequired/database"], result["skipped"])

    def test_failed_subtest_or_package_is_not_a_pass(self):
        for event in [{"Action": "fail", "Test": "TestRequired/sub"}, {"Action": "fail", "Package": "p"}]:
            with self.subTest(event=event):
                self.assertFalse(self.assess([event, {"Action": "pass", "Test": "TestRequired"},
                                              {"Action": "pass", "Package": "p"}])["passed"])

    def test_wrong_name_does_not_satisfy_required_case(self):
        result = self.assess([{"Action": "pass", "Test": "TestRequiredExtra"}, {"Action": "pass", "Package": "p"}])
        self.assertFalse(result["passed"])
        self.assertEqual(["TestRequired"], result["missing"])

    def test_invalid_output_cannot_be_silently_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            log = pathlib.Path(directory) / "events.jsonl"
            log.write_text("compiler or driver failed\n")
            with self.assertRaises(json.JSONDecodeError):
                feedback.check_events(log, ["TestRequired"])

    def test_timeout_is_failure_and_process_is_reaped(self):
        with tempfile.TemporaryDirectory() as directory:
            result = feedback.run_bounded([sys.executable, "-c", "import time; time.sleep(10)"],
                pathlib.Path(directory), os.environ.copy(), pathlib.Path(directory) / "run.log", .05)
            self.assertTrue(result["timed_out"])
            self.assertNotEqual(0, result["returncode"])
            self.assertLess(result["seconds"], 5)


if __name__ == "__main__":
    unittest.main()
