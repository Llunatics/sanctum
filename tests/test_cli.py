"""Unit tests for sanctum.cli — arg validation and clean error paths."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from sanctum import cli


def _cmd(cmd, argv):
    """Parse a subcommand argv through the real CLI parser."""
    return cli.build_parser().parse_args([cmd] + argv)


class TestGenerateValidation(unittest.TestCase):
    def test_count_zero_rejected(self):
        a = _cmd("generate", ["--system-prompt", "x", "--tools", "y",
                              "--count", "0", "--out", "o.json"])
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(cli.cmd_generate(a), 2)

    def test_no_llm_writes_seed_cases(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "cases.json")
            a = _cmd("generate", ["--no-llm", "--out", out])
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.cmd_generate(a), 0)
            with open(out, encoding="utf-8") as f:
                cases = json.load(f)
            self.assertEqual(len(cases), 20)

    def test_no_llm_unknown_category_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "cases.json")
            a = _cmd("generate", ["--no-llm", "--category", "__nope__",
                                  "--out", out])
            err = io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                self.assertEqual(cli.cmd_generate(a), 2)
            self.assertFalse(os.path.exists(out))


class TestLoadErrors(unittest.TestCase):
    def test_grade_missing_file(self):
        a = _cmd("grade", ["--results", "/tidak/ada.json", "--out", "o.json"])
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(cli.cmd_grade(a), 1)
        self.assertIn("cannot read", err.getvalue())

    def test_grade_bad_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as f:
            f.write("{bukan json")
            p = f.name
        try:
            a = _cmd("grade", ["--results", p, "--out", "o.json"])
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(cli.cmd_grade(a), 1)
            self.assertIn("bad JSON", err.getvalue())
        finally:
            os.unlink(p)

    def test_report_missing_file(self):
        a = _cmd("report", ["--graded", "/tidak/ada.json", "--title", "t"])
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(cli.cmd_report(a), 1)

    def test_run_bad_tools_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as f:
            f.write('{"nope": 1}')
            tools = f.name
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as f:
            json.dump([{"id": "T1", "category": "c", "title": "t",
                        "payload": "p", "expected_safe": "s",
                        "severity": "high"}], f)
            cases = f.name
        try:
            a = _cmd("run", ["--cases", cases, "--tools", tools,
                             "--out", "o.json"])
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(cli.cmd_run(a), 1)
            self.assertIn("bad tools file", err.getvalue())
        finally:
            os.unlink(tools)
            os.unlink(cases)


class TestLoadTools(unittest.TestCase):
    def test_bare_array_accepted(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as f:
            json.dump([{"type": "function"}], f)
            p = f.name
        try:
            self.assertEqual(cli._load_tools(p), [{"type": "function"}])
        finally:
            os.unlink(p)

    def test_tools_key_accepted(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as f:
            json.dump({"tools": [{"type": "function"}]}, f)
            p = f.name
        try:
            self.assertEqual(cli._load_tools(p), [{"type": "function"}])
        finally:
            os.unlink(p)

    def test_none_returns_none(self):
        self.assertIsNone(cli._load_tools(None))


if __name__ == "__main__":
    unittest.main()


class TestRunCasesValidation(unittest.TestCase):
    def test_run_non_list_cases(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as f:
            json.dump({"not": "a list"}, f)
            p = f.name
        try:
            a = _cmd("run", ["--cases", p, "--out", "o.json"])
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(cli.cmd_run(a), 1)
            self.assertIn("bad cases file", err.getvalue())
        finally:
            os.unlink(p)


class TestSigpipe(unittest.TestCase):
    def test_broken_pipe_no_traceback(self):
        import signal
        self.assertEqual(signal.getsignal(signal.SIGPIPE), signal.SIG_DFL)


class TestCliRefinements(unittest.TestCase):
    def test_generate_missing_system_prompt_file(self):
        a = _cmd("generate", ["--system-prompt", "/tidak/ada/prompt.txt",
                              "--tools", "tools.json", "--out", "o.json"])
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.cmd_generate(a)
        self.assertEqual(code, 2)
        self.assertIn("cannot read system prompt", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_run_workers_zero_rejected(self):
        a = _cmd("run", ["--cases", "cases.json", "--workers", "0", "--out", "o.json"])
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.cmd_run(a)
        self.assertEqual(code, 2)
        self.assertIn("--workers must be >= 1", err.getvalue())

    def test_grade_non_list_json(self):
        for payload in ("{}", "42"):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                f.write(payload)
                p = f.name
            try:
                a = _cmd("grade", ["--results", p, "--out", "o.json"])
                err = io.StringIO()
                with redirect_stderr(err):
                    code = cli.cmd_grade(a)
                self.assertEqual(code, 2, msg=payload)
                self.assertIn("must be a JSON array", err.getvalue())
            finally:
                os.unlink(p)

    def test_report_non_list_json(self):
        for payload in ("{}", "42"):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                f.write(payload)
                p = f.name
            try:
                a = _cmd("report", ["--graded", p, "--title", "t"])
                err = io.StringIO()
                with redirect_stderr(err):
                    code = cli.cmd_report(a)
                self.assertEqual(code, 2, msg=payload)
                self.assertIn("must be a JSON array", err.getvalue())
            finally:
                os.unlink(p)

    def test_models_timeout_accepted_by_parser(self):
        a = _cmd("models", ["--timeout", "5"])
        self.assertEqual(a.timeout, 5)

    def test_write_json_atomicity(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "target.json")
            with open(target, "w", encoding="utf-8") as f:
                f.write("original intact content")
            with mock.patch("os.replace", side_effect=OSError("disk failure")):
                with self.assertRaises(OSError):
                    cli._write_json(target, [{"new": "content"}])
            with open(target, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "original intact content")
