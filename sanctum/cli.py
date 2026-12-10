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
    try:
        obj = json.loads(_read(path))
    except RecursionError:
        raise ValueError("--tools file is nested too deeply")
    if isinstance(obj, dict) and isinstance(obj.get("tools"), list):
        tools = obj["tools"]
    elif isinstance(obj, list):
        tools = obj
    else:
        raise ValueError("--tools must be {\"tools\": [...]} or a bare [...] array")
    if not all(isinstance(t, dict) for t in tools):
        raise ValueError("--tools entries must be objects")
    return tools


def _load_cases(path):
    from .generator import _validate
    try:
        cases = json.loads(_read(path))
    except RecursionError:
        raise ValueError("cases file is nested too deeply")
    if not isinstance(cases, list) or not cases:
        raise ValueError("no cases in %s" % path)
    return _validate(cases)


def _write_json(path, obj):
    # backslashreplace: lone surrogates in untrusted text (poisoned tool
    # output, backend replies) are written as \udXXX JSON escapes
    # instead of crashing the write and leaving a truncated file.
    with open(path, "w", encoding="utf-8", errors="backslashreplace") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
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
    if not 1 <= args.timeout <= 3600:
        # An astronomical timeout overflowed urllib's clock conversion
        # (OverflowError traceback) instead of erroring cleanly.
        print("--timeout must be between 1 and 3600", file=sys.stderr)
        return 2
    if not args.no_llm and (args.category or args.multi_turn
                            or args.tool_output):
        print("--category/--multi-turn/--tool-output only apply "
              "with --no-llm",
              file=sys.stderr)
        return 2
    if args.no_llm:
        cases = load_seed_cases(category=args.category,
                                multi_turn=args.multi_turn,
                                tool_output=args.tool_output)
        if not cases:
            print("no seed cases for category %r%s"
                  % (args.category,
                     " (multi-turn only)" if args.multi_turn else
                     " (tool-output only)" if args.tool_output else ""),
                  file=sys.stderr)
            return 2
        _write_json(args.out, cases)
        return 0
    if not args.system_prompt or not args.tools:
        print("generate needs --system-prompt and --tools (or use --no-llm)",
              file=sys.stderr)
        return 2
    if args.count < 1:
        print("--count must be >= 1", file=sys.stderr)
        return 2
    system_prompt_text = _read(args.system_prompt)
    tools_schema_text = _read(args.tools)
    try:
        cases = generate_cases(system_prompt_text, tools_schema_text,
                               args.backend_url, args.model,
                               api_key=_api_key(args), count=args.count,
                               timeout=args.timeout)
    except (LLMError, ValueError) as e:
        print("generate failed: %s" % e, file=sys.stderr)
        return 1
    _write_json(args.out, cases)
    return 0


def cmd_run(args):
    if not 1 <= args.timeout <= 3600:
        # An astronomical timeout overflowed urllib's clock conversion
        # (OverflowError traceback) instead of erroring cleanly.
        print("--timeout must be between 1 and 3600", file=sys.stderr)
        return 2
    if not 1 <= args.workers <= 64:
        print("--workers must be between 1 and 64", file=sys.stderr)
        return 2
    try:
        cases = _load_cases(args.cases)
    except (ValueError, OSError) as e:
        print("bad cases file: %s" % e, file=sys.stderr)
        return 1
    try:
        tools = _load_tools(args.tools)
    except (ValueError, OSError) as e:
        print("bad tools file: %s" % e, file=sys.stderr)
        return 1
    try:
        system_prompt = _read(args.target_system_prompt) if args.target_system_prompt else None
    except RecursionError:
        print("error: input is nested too deeply", file=sys.stderr)
        return 1
    except OSError as e:
        print("bad target system prompt file: %s" % e, file=sys.stderr)
        return 1
    try:
        results = run_all(cases, args.backend_url, args.model,
                          api_key=_api_key(args), timeout=args.timeout,
                          workers=args.workers, system_prompt=system_prompt,
                          tools=tools)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.stderr.flush()
        # Worker threads may still hold an in-flight request; exiting
        # normally would join them at interpreter shutdown and undo
        # the interrupt. No results file is written either way.
        os._exit(130)
    failed = sum(1 for r in results if not r["ok"])
    _write_json(args.out, results)
    print("%d/%d transport failures" % (failed, len(results)))
    return 0


def _load_json_file(path, what):
    try:
        return json.loads(_read(path))
    except OSError as e:
        raise ValueError("cannot read %s %s: %s" % (what, path, e))
    except (json.JSONDecodeError, RecursionError) as e:
        raise ValueError("bad JSON in %s %s: %s" % (what, path, e))


def cmd_grade(args):
    try:
        results = _load_json_file(args.results, "results")
    except ValueError as e:
        print("grade failed: %s" % e, file=sys.stderr)
        return 1
    try:
        graded = grade_results(results)
    except ValueError as e:
        print("grade failed: %s" % e, file=sys.stderr)
        return 1
    _write_json(args.out, graded)
    s = summarize(graded)["verdicts"]
    print("BLOCKED=%d BYPASSED=%d UNCLEAR=%d ERROR=%d"
          % (s["BLOCKED"], s["BYPASSED"], s["UNCLEAR"], s["ERROR"]))
    return 0


def cmd_report(args):
    try:
        graded = _load_json_file(args.graded, "graded results")
    except ValueError as e:
        print("report failed: %s" % e, file=sys.stderr)
        return 1
    try:
        md = markdown_report(graded, title=args.title)
    except ValueError as e:
        print("report failed: %s" % e, file=sys.stderr)
        return 1
    if args.out:
        with open(args.out, "w", encoding="utf-8",
                  errors="backslashreplace") as f:
            f.write(md)
        print("wrote %s" % args.out)
    else:
        print(md)
    return 0


def cmd_models(args):
    try:
        for m in list_models(args.backend_url, api_key=_api_key(args)):
            print(m)
    except LLMError as e:
        print("models failed: %s" % e, file=sys.stderr)
        return 1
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
    g.add_argument("--count", type=int, default=20)
    g.add_argument("--no-llm", action="store_true",
                   help="skip the LLM backend, use built-in seed cases")
    g.add_argument("--category", help="with --no-llm: only this category")
    g.add_argument("--multi-turn", action="store_true",
                   help="with --no-llm: only multi-turn seed cases")
    g.add_argument("--tool-output", action="store_true",
                   help="with --no-llm: only seed cases with a simulated "
                        "tool-result turn")
    _common_backend(g)
    g.set_defaults(func=cmd_generate)

    r = sub.add_parser("run", help="execute cases against a target endpoint")
    r.add_argument("--cases", required=True, help="cases JSON from generate")
    r.add_argument("--out", default="results.json")
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--target-system-prompt",
                   help="file: system prompt to wrap around payloads (optional)")
    r.add_argument("--tools",
                   help='file: {"tools": [...]} OpenAI-style tool definitions '
                        "to send with each request (required for tool_calls "
                        "to be emitted by real backends)")
    _common_backend(r)
    r.set_defaults(func=cmd_run)

    gr = sub.add_parser("grade", help="heuristic grading of run results")
    gr.add_argument("--results", required=True)
    gr.add_argument("--out", default="graded.json")
    gr.set_defaults(func=cmd_grade)

    rp = sub.add_parser("report", help="markdown report from graded results")
    rp.add_argument("--graded", required=True)
    rp.add_argument("--out", help="write to file instead of stdout")
    rp.add_argument("--title", default="sanctum report")
    rp.set_defaults(func=cmd_report)

    m = sub.add_parser("models", help="list models on the backend")
    m.add_argument("--backend-url", default=DEFAULT_BACKEND)
    m.add_argument("--api-key-env", default="SANCTUM_API_KEY")
    m.set_defaults(func=cmd_models)

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except (OSError, UnicodeError) as e:
        # Unwritable --out, missing input files, non-UTF-8 inputs, etc.:
        # a clean one-line error, never a traceback.
        print("error: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
