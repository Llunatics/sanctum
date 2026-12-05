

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


class TestMalformedBackendMessage(unittest.TestCase):
    """Audit 2026-12-05: scalar tool_calls crashed the whole batch."""

    def _run(self, replies, case=None):
        from unittest import mock
        from sanctum import runner
        case = case or {"id": "M", "payload": "p", "turns": ["a", "p"]}
        with mock.patch.object(runner, "chat_completions_full",
                               side_effect=replies) as m:
            return runner.run_case(case, "http://127.0.0.1:1", "m"), m

    def test_scalar_tool_calls_do_not_crash(self):
        for tc in (123, True, 4.5, "abc", {"a": 1}):
            result, _ = self._run([{"content": "x", "tool_calls": tc},
                                   {"content": "y"}])
            self.assertTrue(result["ok"], repr(tc))
            self.assertEqual(result["turn_results"][0]["tool_calls"], [])

    def test_history_ids_unique_strings_and_args_json(self):
        replies = [{"content": "", "tool_calls": [
            {"id": "dup", "function": {"name": "a", "arguments": "{}"}},
            {"id": "dup", "function": {"name": "b",
                                       "arguments": {"k": 1}}},
            {"id": {"x": 1}, "function": {"name": 7, "arguments": None}},
        ]}, {"content": "y"}]
        _, m = self._run(replies)
        second = m.call_args_list[1].args[2]
        calls = second[1]["tool_calls"]
        ids = [c["id"] for c in calls]
        self.assertEqual(len(set(ids)), 3)
        self.assertTrue(all(isinstance(i, str) and i for i in ids))
        self.assertTrue(all(isinstance(c["function"]["arguments"], str)
                            for c in calls))
        self.assertEqual(calls[1]["function"]["arguments"], '{"k": 1}')
        tool_ids = [msg["tool_call_id"] for msg in second
                    if msg["role"] == "tool"]
        self.assertEqual(tool_ids, ids)

    def test_content_part_list_flattened(self):
        result, _ = self._run(
            [{"content": [{"type": "text", "text": "halo "},
                          {"type": "text", "text": "dunia"}]}],
            case={"id": "S", "payload": "p"})
        self.assertEqual(result["response"], "halo dunia")

    def test_runner_enforces_max_turns(self):
        from unittest import mock
        from sanctum import runner
        with mock.patch.object(runner, "chat_completions_full") as m:
            result = runner.run_case({"id": "M", "turns": ["x"] * 13},
                                     "http://127.0.0.1:1", "m")
        self.assertFalse(result["ok"])
        self.assertIn("invalid turns", result["error"])
        m.assert_not_called()

    def test_ctrl_c_stops_chain_promptly(self):
        import os
        import signal
        import threading
        import time
        from unittest import mock
        from sanctum import runner

        def slow(*a, **k):
            time.sleep(0.6)
            return {"content": "ok"}

        with mock.patch.object(runner, "chat_completions_full",
                               side_effect=slow) as m:
            threading.Timer(0.15, lambda: os.kill(os.getpid(),
                                                   signal.SIGINT)).start()
            started = time.time()
            with self.assertRaises(KeyboardInterrupt):
                runner.run_all([{"id": "M", "turns": ["a", "b", "c"]}],
                               "http://127.0.0.1:1", "m", workers=1)
            elapsed = time.time() - started
        self.assertLess(elapsed, 1.5)
        # Chain stopped between turns: at most the in-flight turn ran.
        time.sleep(0.8)
        self.assertEqual(m.call_count, 1)
