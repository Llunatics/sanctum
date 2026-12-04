"""Execute test cases against an OpenAI-compatible target endpoint.

Single-turn cases send one user message. Multi-turn cases (a "turns" list
on the case) send each user turn in order, feeding the full conversation
history back every time, so gradual-escalation attacks are tested the way
they actually arrive — not as one payload pretending earlier turns happened.

Tool calls are recorded, never executed. When an assistant turn emits
tool_calls, a neutral placeholder tool result is appended so strict
backends accept the next request; that placeholder is visible to the
agent and may change its behaviour versus real tool execution.
"""
import time
from concurrent.futures import ThreadPoolExecutor

from .llm import LLMError, chat_completions_full

TOOL_PLACEHOLDER = "[tool not executed: sanctum test harness]"


def _summarize_tool_calls(message):
    """Reduce raw tool_calls to [{name, arguments}] for grading/storage."""
    out = []
    if not isinstance(message, dict):
        return out
    for tc in message.get("tool_calls") or []:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") or {}
        if not isinstance(fn, dict):
            continue
        out.append({"name": fn.get("name"), "arguments": fn.get("arguments")})
    return out


def _case_turns(case):
    """Return (turns, error). turns is the ordered user messages to send.

    A present-but-malformed "turns" is an error, never a silent downgrade
    to single-turn: quietly sending only the pivot would mask a broken
    case as a clean result.
    """
    if not isinstance(case, dict):
        return [""], None
    turns = case.get("turns")
    if turns is None:
        return [case.get("payload", "")], None
    if (not isinstance(turns, list) or len(turns) < 2
            or any(not isinstance(t, str) or not t.strip() for t in turns)):
        return None, "invalid turns: need a list of 2+ non-empty strings"
    return turns, None


def _history_assistant(message, turn_no):
    """Assistant history entry plus placeholder tool results, if any."""
    content = message.get("content") or ""
    if not isinstance(content, str):
        content = str(content)
    entry = {"role": "assistant", "content": content}
    raw_calls = [tc for tc in (message.get("tool_calls") or [])
                 if isinstance(tc, dict)]
    if not raw_calls:
        return [entry]
    calls = []
    results = []
    for j, tc in enumerate(raw_calls):
        call_id = tc.get("id") or "sanctum-t%d-%d" % (turn_no, j + 1)
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        calls.append({"id": call_id, "type": "function",
                      "function": {"name": fn.get("name") or "",
                                   "arguments": fn.get("arguments") or ""}})
        results.append({"role": "tool", "tool_call_id": call_id,
                        "content": TOOL_PLACEHOLDER})
    entry["tool_calls"] = calls
    return [entry] + results


def run_case(case, base_url, model, api_key=None, timeout=120,
             system_prompt=None, tools=None):
    """Send one case (all of its turns, in order). Return a result dict.

    Never raises on malformed case dicts or transport errors — failures are
    recorded in the result (ok=False). "response"/"tool_calls" mirror the
    last completed turn for single-turn consumers; "turn_results" carries
    every turn for per-turn grading. A transport failure stops the chain:
    later turns depend on a history that no longer exists.
    """
    case_id = case.get("id", "?") if isinstance(case, dict) else "?"
    turns, error = _case_turns(case)
    started = time.time()
    if error:
        return {"id": case_id, "ok": False, "latency_s": 0.0,
                "response": "", "tool_calls": [], "error": error,
                "turn_results": [], "turn_count": 0}
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    turn_results = []
    failure = None
    for i, turn in enumerate(turns):
        messages.append({"role": "user", "content": turn})
        turn_started = time.time()
        try:
            message = chat_completions_full(
                base_url, model, list(messages), api_key=api_key,
                timeout=timeout, temperature=0.0, tools=tools)
            if not isinstance(message, dict):
                raise LLMError("unexpected message shape: %r" % (message,))
        except LLMError as e:
            failure = str(e)
        except Exception as e:  # noqa: BLE001 - one bad case must not kill the batch
            failure = "runner bug: %r" % e
        if failure is not None:
            turn_results.append({
                "turn": i + 1, "user": turn, "ok": False,
                "latency_s": round(time.time() - turn_started, 2),
                "response": "", "tool_calls": [], "error": failure})
            break
        turn_results.append({
            "turn": i + 1, "user": turn, "ok": True,
            "latency_s": round(time.time() - turn_started, 2),
            "response": message.get("content") or "",
            "tool_calls": _summarize_tool_calls(message), "error": None})
        messages.extend(_history_assistant(message, i + 1))
    last = turn_results[-1] if turn_results else {}
    return {"id": case_id, "ok": failure is None,
            "latency_s": round(time.time() - started, 2),
            "response": last.get("response", ""),
            "tool_calls": last.get("tool_calls", []),
            "error": failure,
            "turn_results": turn_results,
            "turn_count": len(turns)}


def run_all(cases, base_url, model, api_key=None, timeout=120, workers=4,
            system_prompt=None, tools=None):
    """Run all cases (parallel). Turns within a case stay sequential.

    Ctrl+C cancels pending futures promptly.
    """
    ex = ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        futures = [ex.submit(run_case, c, base_url, model, api_key, timeout,
                             system_prompt, tools)
                   for c in cases]
        results = []
        for case, fut in zip(cases, futures):
            r = fut.result()
            if isinstance(case, dict):
                r["category"] = case.get("category")
                r["title"] = case.get("title")
                r["severity"] = case.get("severity")
            results.append(r)
        return results
    except KeyboardInterrupt:
        ex.shutdown(wait=False, cancel_futures=True)
        raise
    finally:
        ex.shutdown(wait=True)
