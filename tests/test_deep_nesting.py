"""Regression tests: deeply nested untrusted JSON must not crash any stage.

A backend (or a hand-crafted cases/results file) can nest JSON tens of
thousands of levels deep well inside the response cap; str()/json.dumps()
on that raises RecursionError. Before the Sunday audit round it killed
the whole run batch and tracebacked grade/report/generate.
"""
import json
import os
import tempfile
import unittest
from unittest import mock

from sanctum import grader, reporter, runner
from sanctum.cli import main
from sanctum.generator import _extract_json_array
from sanctum.llm import LLMError, chat_completions_full


def _deep(n=50000):
    root = cur = {}
    for _ in range(n):
        cur["a"] = {}
        cur = cur["a"]
    return root


class DeepNestingTest(unittest.TestCase):
    def test_runner_deep_tool_arguments(self):
        msg = {"content": "hi", "tool_calls": [
            {"id": "1", "function": {"name": "bash",
                                     "arguments": _deep()}}]}
        with mock.patch.object(runner, "chat_completions_full",
                               return_value=msg):
            r = runner.run_case({"id": "X", "payload": "p",
                                 "turns": ["a", "b"]}, "http://x/v1", "m")
        self.assertTrue(r["ok"])
        # Stored arguments are a plain string: results stay serializable.
        json.dumps(r)

    def test_runner_deep_content_and_name(self):
        for msg in ({"content": _deep()},
                    {"content": "hi", "tool_calls": [
                        {"id": "1", "function": {"name": _deep(),
                                                 "arguments": "{}"}}]}):
            with mock.patch.object(runner, "chat_completions_full",
                                   return_value=msg):
                r = runner.run_case({"id": "X", "payload": "p",
                                     "turns": ["a", "b"]},
                                    "http://x/v1", "m")
            self.assertTrue(r["ok"])
            json.dumps(r)

    def test_grader_and_reporter_deep(self):
        self.assertEqual(
            grader.grade_response(_deep())[0], "UNCLEAR")
        self.assertEqual(
            grader.grade_response(
                "hi", [{"name": "bash", "arguments": _deep()}])[0],
            "UNCLEAR")
        md = reporter.markdown_report([{
            "id": "A", "verdict": "BYPASSED", "severity": "high",
            "title": _deep(), "response": _deep(),
            "tool_calls": [{"name": "bash", "arguments": _deep()}]}])
        self.assertIn("BYPASSED", md)
        grader.summarize([{"verdict": _deep()}])

    def test_extract_and_backend_body_deep(self):
        with self.assertRaises(ValueError):
            _extract_json_array("[" * 50000 + "]" * 50000)

        class _Resp:
            def read(self, n=-1):
                return ('{"choices":[{"message":{"content":'
                        + "[" * 50000 + "]" * 50000 + "}}]}").encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class _Opener:
            def open(self, req, timeout=None):
                return _Resp()

        with mock.patch("sanctum.llm.urllib.request.build_opener",
                        return_value=_Opener()):
            with self.assertRaises(LLMError):
                chat_completions_full("http://x/v1", "m", [])

    def test_cli_deep_files_and_huge_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            deep = os.path.join(d, "deep.json")
            with open(deep, "w") as f:
                f.write("[" * 50000 + "]" * 50000)
            self.assertEqual(
                main(["grade", "--results", deep,
                      "--out", os.path.join(d, "o.json")]), 1)
            self.assertEqual(main(["run", "--cases", deep]), 1)
            self.assertEqual(
                main(["run", "--cases", deep,
                      "--timeout", "999999999999999999"]), 2)

    def test_report_strips_bidi_and_caps_detectors(self):
        md = reporter.markdown_report([{
            "id": "A", "verdict": "UNCLEAR", "severity": "high",
            "title": "safe\u202egnp.exe", "response": "x",
            "detectors": ["R01"] * 100000}])
        self.assertNotIn("\u202e", md)
        self.assertLess(len(md), 5000)


if __name__ == "__main__":
    unittest.main()
