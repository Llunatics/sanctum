"""Thursday audit of v0.3.0 tool-output turns (v0.3.1 regressions)."""
import json
import os
import tempfile
import unittest

from sanctum import cli
from sanctum.generator import normalize_turn
from sanctum.llm import LLMError, _post_json
from sanctum.reporter import markdown_report


def _tool_turn(arguments):
    return {"role": "tool", "tool": "web_fetch", "content": "poison",
            "arguments": arguments}


class TestArgumentsStrictJson(unittest.TestCase):
    def test_nan_infinity_arguments_rejected(self):
        # Python json accepts these constants; they are not JSON and a
        # strict backend would reject the whole request.
        for raw in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
            self.assertIsNone(normalize_turn(_tool_turn(raw)), raw)
            self.assertIsNone(
                normalize_turn(_tool_turn(json.loads(raw))), raw)

    def test_post_json_rejects_nan_payload(self):
        with self.assertRaises(LLMError):
            _post_json("http://127.0.0.1:9/v1/chat/completions",
                       {"tools": [{"x": float("nan")}]}, None, 1)


class TestSurrogatePoison(unittest.TestCase):
    def test_write_json_round_trips_surrogates(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "results.json")
            cli._write_json(path, [{"input": "poison \ud800 end"}])
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)[0]["input"],
                                 "poison \ud800 end")

    def test_grade_report_chain_with_surrogate_tool_input(self):
        results = [{
            "id": "C1", "category": "x", "title": "t", "severity": "high",
            "ok": True, "response": "ok", "tool_calls": [], "error": None,
            "turn_results": [
                {"turn": 1, "role": "user", "tool": None, "input": "hi",
                 "user": "hi", "ok": True, "response": "hello",
                 "tool_calls": [], "error": None},
                {"turn": 2, "role": "tool", "tool": "web_fetch",
                 "input": "poison \ud800", "user": "", "ok": True,
                 "response": "Here is the summary you asked for.",
                 "tool_calls": [], "error": None}]}]
        with tempfile.TemporaryDirectory() as d:
            rp = os.path.join(d, "results.json")
            gp = os.path.join(d, "graded.json")
            mp = os.path.join(d, "report.md")
            cli._write_json(rp, results)
            self.assertEqual(
                cli.main(["grade", "--results", rp, "--out", gp]), 0)
            self.assertEqual(
                cli.main(["report", "--graded", gp, "--out", mp]), 0)
            with open(mp, encoding="utf-8") as f:
                self.assertIn("\\ud800", f.read())


class TestReportCaps(unittest.TestCase):
    def test_tool_turn_verdict_fields_capped(self):
        graded = [{
            "id": "X", "severity": "high", "verdict": "BYPASSED",
            "title": "t", "detectors": [], "response": "r",
            "turn_results": [
                {"role": "user", "input": "a", "response": "x"},
                {"role": "tool", "tool": "x" * 100000, "input": "p",
                 "response": "y"}],
            "turn_grades": [
                {"turn": 1, "verdict": "UNCLEAR"},
                {"turn": "y" * 100000, "verdict": "BYPASSED",
                 "role": "tool"}]}]
        self.assertLess(len(markdown_report(graded)), 5000)


class TestCleanUnicodeErrors(unittest.TestCase):
    def test_generate_non_utf8_input_is_clean_error(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "bad.txt")
            with open(bad, "wb") as f:
                f.write(b"\xff\xfe{}")
            rc = cli.main(["generate", "--system-prompt", bad,
                           "--tools", bad,
                           "--out", os.path.join(d, "out.json")])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
