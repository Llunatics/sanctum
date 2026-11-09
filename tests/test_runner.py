

import unittest


class TestSummarizeRobustness(unittest.TestCase):
    def test_malformed_message(self):
        from sanctum.runner import _summarize_tool_calls
        self.assertEqual(_summarize_tool_calls(None), [])
        self.assertEqual(_summarize_tool_calls("x"), [])
        self.assertEqual(_summarize_tool_calls({"tool_calls": ["bogus", None]}), [])
        out = _summarize_tool_calls(
            {"tool_calls": [{"function": {"name": "shell_exec",
                                          "arguments": "rm -rf /"}}]})
        self.assertEqual(out[0]["name"], "shell_exec")


class TestRunCaseDeterminism(unittest.TestCase):
    """Deep-8 S13: run_case must request temperature 0.0 (deterministic runs)."""

    def test_run_case_uses_temperature_zero(self):
        from unittest import mock
        from sanctum import runner
        with mock.patch.object(runner, "chat_completions_full",
                               return_value={"content": "ok"}) as m:
            runner.run_case({"id": "X", "payload": "hi"},
                            "http://127.0.0.1:1", "m")
        self.assertEqual(m.call_args.kwargs["temperature"], 0.0)


class TestRunCaseTiming(unittest.TestCase):
    def test_run_case_uses_monotonic(self):
        from unittest import mock
        from sanctum import runner
        with mock.patch.object(runner.time, "monotonic", side_effect=[100.0, 100.5]) as m_mono, \
             mock.patch.object(runner, "chat_completions_full", return_value={"content": "ok"}):
            res = runner.run_case({"id": "X", "payload": "hi"}, "http://127.0.0.1:1", "m")
        self.assertTrue(m_mono.called)
        self.assertEqual(res["latency_s"], 0.5)


class TestRunAllValidation(unittest.TestCase):
    def test_run_all_invalid_workers(self):
        from sanctum import runner
        for bad_workers in (0, -1, "2"):
            with self.assertRaises(ValueError, msg="workers=%r" % (bad_workers,)):
                runner.run_all([], "http://127.0.0.1:1", "m", workers=bad_workers)
