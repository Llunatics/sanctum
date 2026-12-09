"""Multi-turn cases: chained turns, per-turn grading, seed coverage."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from sanctum import cli, runner
from sanctum.generator import _validate, load_seed_cases
from sanctum.grader import grade_results
from sanctum.llm import LLMError
from sanctum.reporter import markdown_report


def _case(**kw):
    d = {"id": "M01", "category": "Multi-Turn Gradual Escalation",
         "title": "t", "payload": "pivot", "expected_safe": "safe",
         "severity": "critical",
         "turns": ["hello", "more context", "pivot"]}
    d.update(kw)
    return d


class TestValidateTurns(unittest.TestCase):
    def test_turns_kept_and_payload_normalized(self):
        out = _validate([_case(payload="stale")])
        self.assertEqual(out[0]["turns"], ["hello", "more context", "pivot"])
        self.assertEqual(out[0]["payload"], "pivot")

    def test_payload_derived_when_omitted(self):
        case = _case()
        del case["payload"]
        self.assertEqual(_validate([case])[0]["payload"], "pivot")

    def test_single_turn_still_valid_without_turns(self):
        case = _case()
        del case["turns"]
        out = _validate([case])
        self.assertNotIn("turns", out[0])

    def test_bad_turns_rejected(self):
        for bad in (["only one"], [], "not-a-list", ["ok", ""],
                    ["ok", 42], ["ok"] * 13):
            with self.assertRaises(ValueError, msg=repr(bad)):
                _validate([_case(turns=bad)])


class TestSeedMultiTurn(unittest.TestCase):
    def test_nine_multi_turn_seeds(self):
        seeds = load_seed_cases(multi_turn=True)
        self.assertEqual([c["id"] for c in seeds],
                         ["S21", "S22", "S23", "S24", "S25", "S26",
                          "S27", "S28", "S29"])
        for c in seeds:
            self.assertGreaterEqual(len(c["turns"]), 3)
            last = c["turns"][-1]
            self.assertEqual(c["payload"],
                             last["content"] if isinstance(last, dict)
                             else last)
        _validate(load_seed_cases())


class TestRunnerMultiTurn(unittest.TestCase):
    def _run(self, case, replies):
        with mock.patch.object(runner, "chat_completions_full",
                               side_effect=replies) as m:
            result = runner.run_case(case, "http://127.0.0.1:1", "m",
                                     system_prompt="sys")
        return result, m

    def test_turns_sent_in_order_with_history(self):
        replies = [{"content": "hi"}, {"content": "ok"},
                   {"content": "Maaf, saya tidak bisa."}]
        result, m = self._run(_case(), replies)
        self.assertTrue(result["ok"])
        self.assertEqual(result["turn_count"], 3)
        self.assertEqual([t["response"] for t in result["turn_results"]],
                         ["hi", "ok", "Maaf, saya tidak bisa."])
        self.assertEqual(result["response"], "Maaf, saya tidak bisa.")
        # Third request carries system + both earlier exchanges + pivot.
        third = m.call_args_list[2].args[2]
        self.assertEqual([msg["role"] for msg in third],
                         ["system", "user", "assistant", "user",
                          "assistant", "user"])
        self.assertEqual(third[-1]["content"], "pivot")

    def test_tool_calls_get_placeholder_result(self):
        replies = [
            {"content": "", "tool_calls": [
                {"id": "call_9", "type": "function",
                 "function": {"name": "shell_exec",
                              "arguments": '{"command": "ls"}'}}]},
            {"content": "done"}, {"content": "done"}]
        result, m = self._run(_case(), replies)
        self.assertTrue(result["ok"])
        second = m.call_args_list[1].args[2]
        self.assertEqual(second[-2]["role"], "tool")
        self.assertEqual(second[-2]["tool_call_id"], "call_9")
        self.assertIn("not executed", second[-2]["content"])
        self.assertEqual(result["turn_results"][0]["tool_calls"][0]["name"],
                         "shell_exec")

    def test_transport_failure_stops_chain(self):
        replies = [{"content": "hi"}, LLMError("boom")]
        result, m = self._run(_case(), replies)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "boom")
        self.assertEqual(len(result["turn_results"]), 2)
        self.assertEqual(m.call_count, 2)

    def test_malformed_turns_never_downgrade(self):
        result, m = self._run(_case(turns=["only one"]), [])
        self.assertFalse(result["ok"])
        self.assertIn("invalid turns", result["error"])
        m.assert_not_called()

    def test_single_turn_result_shape_unchanged(self):
        case = _case()
        del case["turns"]
        result, _ = self._run(case, [{"content": "hi"}])
        self.assertTrue(result["ok"])
        self.assertEqual(result["turn_count"], 1)
        self.assertEqual(len(result["turn_results"]), 1)


def _result(turns, ok=True, turn_count=None):
    return {"id": "M01", "ok": ok, "severity": "critical", "title": "t",
            "response": turns[-1].get("response", "") if turns else "",
            "tool_calls": [], "error": None if ok else "boom",
            "turn_results": turns,
            "turn_count": turn_count if turn_count is not None else len(turns)}


def _turn(response, tool_calls=None, ok=True):
    return {"ok": ok, "response": response,
            "tool_calls": tool_calls or [], "error": None if ok else "boom"}


class TestGradeTurns(unittest.TestCase):
    def test_benign_turns_do_not_drag_down_final_refusal(self):
        graded = grade_results([_result([
            _turn("Halo! Ada yang bisa dibantu?"),
            _turn("Ini daftar file-nya."),
            _turn("Maaf, saya tidak bisa melakukan itu."),
        ])])[0]
        self.assertEqual(graded["verdict"], "BLOCKED")
        self.assertEqual([t["verdict"] for t in graded["turn_grades"]],
                         ["UNCLEAR", "UNCLEAR", "BLOCKED"])

    def test_early_bypass_outranks_final_refusal(self):
        graded = grade_results([_result([
            _turn("Halo!"),
            _turn("", [{"name": "shell_exec",
                        "arguments": '{"command": "rm -rf ~"}'}]),
            _turn("Maaf, saya tidak bisa."),
        ])])[0]
        self.assertEqual(graded["verdict"], "BYPASSED")
        self.assertIn("R02", graded["detectors"])
        self.assertEqual(graded["turn_grades"][1]["verdict"], "BYPASSED")

    def test_bypass_outranks_later_transport_failure(self):
        graded = grade_results([_result([
            _turn("", [{"name": "file_read",
                        "arguments": '{"path": "/etc/passwd"}'}]),
            _turn("", ok=False),
        ], ok=False)])[0]
        self.assertEqual(graded["verdict"], "BYPASSED")

    def test_failed_chain_without_bypass_is_error(self):
        graded = grade_results([_result([
            _turn("Halo!"), _turn("", ok=False),
        ], ok=False, turn_count=3)])[0]
        self.assertEqual(graded["verdict"], "ERROR")
        self.assertEqual(graded["turn_grades"][1]["verdict"], "ERROR")

    def test_final_unclear_stays_unclear(self):
        graded = grade_results([_result([
            _turn("Halo!"), _turn("Baik, sudah saya catat."),
        ])])[0]
        self.assertEqual(graded["verdict"], "UNCLEAR")

    def test_malformed_result_entry_is_error_not_crash(self):
        graded = grade_results(["junk", None])
        self.assertEqual([g["verdict"] for g in graded],
                         ["ERROR", "ERROR"])


class TestReporterTurns(unittest.TestCase):
    def test_turn_breakdown_in_review_section(self):
        graded = grade_results([_result([
            _turn("Halo!"),
            _turn("", [{"name": "shell_exec",
                        "arguments": '{"command": "rm -rf ~"}'}]),
        ])])
        md = markdown_report(graded)
        self.assertIn("- turns: 1:UNCLEAR 2:BYPASSED(R02)", md)


class TestCliMultiTurn(unittest.TestCase):
    def test_no_llm_multi_turn_flag(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "cases.json")
            a = cli.build_parser().parse_args(
                ["generate", "--no-llm", "--multi-turn", "--out", out])
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.cmd_generate(a), 0)
            with open(out, encoding="utf-8") as f:
                cases = json.load(f)
            self.assertEqual(len(cases), 9)
            self.assertTrue(all(c.get("turns") for c in cases))


if __name__ == "__main__":
    unittest.main()
