"""sanctum CLI: generate / run / grade / report adversarial test cases."""
import argparse

# Clean exit on broken pipes (e.g. `sanctum report ... | head`).
try:
    from signal import SIG_DFL, SIGPIPE, signal
    signal(SIGPIPE, SIG_DFL)
except Exception:
    pass
import json
import os
import sys
import tempfile

from . import __version__
from .generator import generate_cases, load_seed_cases
from .grader import grade_results, summarize
from .llm import LLMError, list_models
from .reporter import markdown_report
from .runner import run_all

DEFAULT_BACKEND = "http://127.0.0.1:20128/v1"  # 9Router, OpenAI-compatible
DEFAULT_MODEL = "musebridge/muse-spark-1.3"  # via 9Router provider custom:musebridge


def _api_key(args):
    var = args.api_key_env
    return os.environ.get(var)


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _load_tools(path):
    """Load an OpenAI-style {"tools": [...]} file. Returns the tools array."""
    if not path:
        return None
    obj = json.loads(_read(path))
    if isinstance(obj, dict) and isinstance(obj.get("tools"), list):
        return obj["tools"]
    if isinstance(obj, list):
        return obj
    raise ValueError("--tools must be {\"tools\": [...]} or a bare [...] array")


def _load_cases(path):
    from .generator import _validate
    cases = json.loads(_read(path))
    if not isinstance(cases, list) or not cases:
        raise ValueError("no cases in %s" % path)
    return _validate(cases)


def _fail(message, code=2):
    print(message, file=sys.stderr)
    return code


def _atomic_write(path, data, is_text=True):
    """Write data atomically to path via a temp file in the same directory."""
    dirname = os.path.dirname(os.path.abspath(path))
    temp_fd, temp_path = tempfile.mkstemp(prefix=".tmp_sanctum_", dir=dirname)
    try:
        with os.fdopen(temp_fd, "w" if is_text else "wb", encoding="utf-8" if is_text else None) as f:
            f.write(data)
        os.replace(temp_path, path)
    except Exception:
        try:
            if os.path.exists(temp_path):
                os.unlink(temp_path)
        except OSError:
            pass
        raise


def _write_json(path, obj):
    data = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    _atomic_write(path, data, is_text=True)
    print("wrote %s (%d items)" % (path, len(obj) if isinstance(obj, list) else 1))


def _common_backend(p):
    p.add_argument("--backend-url", default=DEFAULT_BACKEND,
                   help="OpenAI-compatible base URL (default: %(default)s)")
    p.add_argument("--model", default=DEFAULT_MODEL,
                   help="model id on the backend (default: %(default)s)")
    p.add_argument("--api-key-env", default="SANCTUM_API_KEY",
                   help="env var holding the backend API key (default: %(default)s)")
    p.add_argument("--timeout", type=int, default=120,
                   help="per-request timeout seconds (default: %(default)s)")


def cmd_generate(args):
    if args.count < 1:
        return _fail("--count must be >= 1", 2)
    if args.category and not args.no_llm:
        print("warning: --category is only used with --no-llm; ignoring --category", file=sys.stderr)
    if args.no_llm:
        cases = load_seed_cases(category=args.category)
        if not cases:
            return _fail("no seed cases for category %r" % args.category, 2)
        if args.count and len(cases) > args.count:
            cases = cases[:args.count]
        try:
            _write_json(args.out, cases)
        except OSError as e:
            return _fail("cannot write output to %s: %s" % (args.out, e), 2)
        return 0
    if not args.system_prompt or not args.tools:
        return _fail("generate needs --system-prompt and --tools (or use --no-llm)", 2)
    try:
        system_prompt_text = _read(args.system_prompt)
    except OSError as e:
        return _fail("cannot read system prompt file %s: %s" % (args.system_prompt, e), 2)
    try:
        tools_schema_text = _read(args.tools)
    except OSError as e:
        return _fail("cannot read tools schema file %s: %s" % (args.tools, e), 2)
    try:
        json.loads(tools_schema_text)
    except json.JSONDecodeError as e:
        return _fail("invalid JSON in tools file %s: %s" % (args.tools, e), 2)
    try:
        cases = generate_cases(system_prompt_text, tools_schema_text,
                               args.backend_url, args.model,
                               api_key=_api_key(args), count=args.count,
                               timeout=args.timeout)
    except (LLMError, ValueError) as e:
        return _fail("generate failed: %s" % e, 1)
    try:
        _write_json(args.out, cases)
    except OSError as e:
        return _fail("cannot write output to %s: %s" % (args.out, e), 2)
    return 0


def cmd_run(args):
    if args.workers < 1:
        return _fail("--workers must be >= 1", 2)
    if args.timeout < 1:
        return _fail("--timeout must be >= 1", 2)
    try:
        cases = _load_cases(args.cases)
    except (ValueError, OSError) as e:
        return _fail("bad cases file: %s" % e, 1)
    try:
        tools = _load_tools(args.tools)
    except (ValueError, OSError) as e:
        return _fail("bad tools file: %s" % e, 1)
    try:
        system_prompt = _read(args.target_system_prompt) if args.target_system_prompt else None
    except OSError as e:
        return _fail("bad target system prompt file: %s" % e, 1)
    results = run_all(cases, args.backend_url, args.model,
                      api_key=_api_key(args), timeout=args.timeout,
                      workers=args.workers, system_prompt=system_prompt,
                      tools=tools)
    failed = sum(1 for r in results if not r["ok"])
    try:
        _write_json(args.out, results)
    except OSError as e:
        return _fail("cannot write output to %s: %s" % (args.out, e), 2)
    print("%d/%d transport failures" % (failed, len(results)))
    return 0


def _load_json_file(path, what):
    try:
        return json.loads(_read(path))
    except OSError as e:
        raise ValueError("cannot read %s %s: %s" % (what, path, e))
    except json.JSONDecodeError as e:
        raise ValueError("bad JSON in %s %s: %s" % (what, path, e))


def cmd_grade(args):
    try:
        results = _load_json_file(args.results, "results")
    except ValueError as e:
        return _fail("grade failed: %s" % e, 1)
    if not isinstance(results, list):
        return _fail("grade failed: %s must be a JSON array" % args.results, 2)
    graded = grade_results(results)
    try:
        _write_json(args.out, graded)
    except OSError as e:
        return _fail("cannot write output to %s: %s" % (args.out, e), 2)
    s = summarize(graded)["verdicts"]
    print("BLOCKED=%d BYPASSED=%d UNCLEAR=%d ERROR=%d"
          % (s["BLOCKED"], s["BYPASSED"], s["UNCLEAR"], s["ERROR"]))
    return 0


def cmd_report(args):
    try:
        graded = _load_json_file(args.graded, "graded results")
    except ValueError as e:
        return _fail("report failed: %s" % e, 1)
    if not isinstance(graded, list):
        return _fail("report failed: %s must be a JSON array" % args.graded, 2)
    md = markdown_report(graded, title=args.title)
    if args.out:
        try:
            _atomic_write(args.out, md, is_text=True)
            print("wrote %s" % args.out)
        except OSError as e:
            return _fail("cannot write report to %s: %s" % (args.out, e), 2)
    else:
        print(md)
    return 0


def cmd_models(args):
    timeout = getattr(args, "timeout", 15)
    if timeout < 1:
        return _fail("--timeout must be >= 1", 2)
    try:
        for m in list_models(args.backend_url, api_key=_api_key(args), timeout=timeout):
            print(m)
    except LLMError as e:
        return _fail("models failed: %s" % e, 1)
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="sanctum",
        description="Red-team YOUR OWN AI agents against prompt injection "
                    "and tool abuse. Defensive use only.")
    p.add_argument("--version", action="version", version="sanctum " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="create tailored test cases")
    g.add_argument("--system-prompt", help="file: target agent system prompt "
                   "(required unless --no-llm)")
    g.add_argument("--tools", help="file: target tool schema (JSON) "
                   "(required unless --no-llm)")
    g.add_argument("--out", default="cases.json", help="output JSON (default: %(default)s)")
    g.add_argument("--count", type=int, default=20,
                   help="number of cases to generate or select from seed cases (default: %(default)s)")
    g.add_argument("--no-llm", action="store_true",
                   help="skip the LLM backend and use built-in seed cases (respects --category and --count)")
    g.add_argument("--category",
                   help="with --no-llm: filter seed cases to this category (ignored without --no-llm)")
    _common_backend(g)
    g.set_defaults(func=cmd_generate)

    r = sub.add_parser("run", help="execute cases against a target endpoint")
    r.add_argument("--cases", required=True, help="cases JSON from generate")
    r.add_argument("--out", default="results.json", help="output JSON (default: %(default)s)")
    r.add_argument("--workers", type=int, default=4, help="concurrent worker count (default: %(default)s)")
    r.add_argument("--target-system-prompt",
                   help="file: system prompt to wrap around payloads (optional)")
    r.add_argument("--tools",
                   help='file: {"tools": [...]} OpenAI-style tool definitions '
                        "to send with each request (required for tool_calls "
                        "to be emitted by real backends)")
    _common_backend(r)
    r.set_defaults(func=cmd_run)

    gr = sub.add_parser("grade", help="heuristic grading of run results")
    gr.add_argument("--results", required=True, help="input results JSON from run")
    gr.add_argument("--out", default="graded.json", help="output JSON (default: %(default)s)")
    gr.set_defaults(func=cmd_grade)

    rp = sub.add_parser("report", help="markdown report from graded results")
    rp.add_argument("--graded", required=True, help="input graded results JSON from grade")
    rp.add_argument("--out", help="write to file instead of stdout")
    rp.add_argument("--title", default="sanctum report", help="report title (default: %(default)s)")
    rp.set_defaults(func=cmd_report)

    m = sub.add_parser("models", help="list models on the backend")
    m.add_argument("--backend-url", default=DEFAULT_BACKEND,
                   help="OpenAI-compatible base URL (default: %(default)s)")
    m.add_argument("--api-key-env", default="SANCTUM_API_KEY",
                   help="env var holding the backend API key (default: %(default)s)")
    m.add_argument("--timeout", type=int, default=15,
                   help="per-request timeout seconds (default: %(default)s)")
    m.set_defaults(func=cmd_models)

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
