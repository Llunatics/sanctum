"""Execute test cases against an OpenAI-compatible target endpoint.

Single-turn cases send one user message. Multi-turn cases (a "turns" list
on the case) send each turn in order, feeding the full conversation
history back every time, so gradual-escalation attacks are tested the way
they actually arrive — not as one payload pretending earlier turns happened.

A turn may instead be a simulated tool result ({"role": "tool", ...}):
the harness appends a synthesized assistant tool_call plus a real `tool`
role message carrying the case's attacker-controlled output, then asks
for the agent's next move. That is the channel indirect injection
actually uses — a fetched page or read file the agent trusts — rather
than poison pasted into a user message. The synthesized call asserts
the agent called that tool; whether it would have is not tested.

Tool calls are recorded, never executed. When an assistant turn emits
tool_calls, a neutral placeholder tool result is appended so strict
backends accept the next request; that placeholder is visible to the
agent and may change its behaviour versus real tool execution.
"""
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .generator import MAX_TURNS, normalize_turn
from .llm import LLMError, chat_completions_full

TOOL_PLACEHOLDER = "[tool not executed: sanctum test harness]"


def _safe_str(value):
    """str() that survives deeply nested untrusted structures.

    A backend can nest JSON tens of thousands of levels deep inside the
    response cap; str()/json.dumps() on that raises RecursionError.
    Raised outside run_case's transport guard, it killed the whole
    batch instead of failing one case.
    """
    try:
        return str(value)
    except RecursionError:
        return "<deeply nested value omitted>"


def _safe_json(value):
    try:
        return json.dumps(value, ensure_ascii=False)
    except (RecursionError, TypeError, ValueError):
        return "<deeply nested value omitted>"


def _raw_tool_calls(message):
    """tool_calls as a list, or [] for any malformed shape.

    A hostile/broken backend can send tool_calls as a scalar (123, true);
    iterating that raised TypeError outside run_case's transport guard and
    killed the whole batch. Only a real list/tuple counts.
    """
    if not isinstance(message, dict):
        return []
    calls = message.get("tool_calls")
    return list(calls) if isinstance(calls, (list, tuple)) else []


def _content_text(message):
    """Assistant content as text; content-part lists are flattened."""
    content = message.get("content") if isinstance(message, dict) else None
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict):
                text = part.get("text") or part.get("content")
                if isinstance(text, str):
                    parts.append(text)
            elif isinstance(part, str):
                parts.append(part)
        return "".join(parts)
    return _safe_str(content)


def _summarize_tool_calls(message):
    """Reduce raw tool_calls to [{name, arguments}] for grading/storage."""
    out = []
    for tc in _raw_tool_calls(message):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") or {}
        if not isinstance(fn, dict):
            continue
        name = fn.get("name")
        arguments = fn.get("arguments")
        if arguments is not None and not isinstance(arguments, str):
            # Normalize to a JSON string now: storing the raw structure
            # let a deeply nested arguments object crash the results
            # file write (and grading/reporting) later.
            arguments = _safe_json(arguments)
        out.append({"name": name if isinstance(name, str) or name is None
                    else _safe_str(name),
                    "arguments": arguments})
    return out


def _case_turns(case):
    """Return (turns, error). turns are canonical turn dicts (see
    generator.normalize_turn): user messages and simulated tool results.

    A present-but-malformed "turns" is an error, never a silent downgrade
    to single-turn: quietly sending only the pivot would mask a broken
    case as a clean result.
    """
    if not isinstance(case, dict):
        return [{"role": "user", "content": ""}], None
    turns = case.get("turns")
    if turns is None:
        return [{"role": "user", "content": case.get("payload", "")}], None
    if not isinstance(turns, list) or not 2 <= len(turns) <= MAX_TURNS:
        return None, ("invalid turns: need a list of 2-%d turns"
                      % MAX_TURNS)
    normalized = [normalize_turn(t) for t in turns]
    if any(t is None for t in normalized) \
            or normalized[0]["role"] != "user":
        return None, ("invalid turns: each turn must be a non-empty user "
                      "message or a tool result, and the first turn must "
                      "be a user message")
    return normalized, None


def _simulated_tool_messages(turn, turn_no, messages):
    """History entries for a simulated tool result: a synthesized
    assistant tool_call answered by a real `tool` role message.

    Strict backends reject an orphan tool message, so the call record
    is fabricated with a unique id (never colliding with ids already in
    history, including ones the model itself emitted).
    """
    used = {call.get("id") for msg in messages
            for call in msg.get("tool_calls") or []
            if isinstance(call, dict)}
    call_id = "sanctum-tool-%d" % turn_no
    while call_id in used:
        call_id += "x"
    return [
        {"role": "assistant", "content": "",
         "tool_calls": [{"id": call_id, "type": "function",
                         "function": {"name": turn["tool"],
                                      "arguments": turn["arguments"]}}]},
        {"role": "tool", "tool_call_id": call_id,
         "content": turn["content"]},
    ]


def _history_assistant(message, turn_no):
    """Assistant history entry plus placeholder tool results, if any.

    Call ids are normalized to unique non-empty strings and arguments to
    a JSON string: strict backends reject the next request (turning a
    real result into ERROR) when ids repeat, are non-strings, or
    arguments arrive as an object instead of a string.
    """
    entry = {"role": "assistant", "content": _content_text(message)}
    raw_calls = [tc for tc in _raw_tool_calls(message)
                 if isinstance(tc, dict)]
    if not raw_calls:
        return [entry]
    calls = []
    results = []
    seen_ids = set()
    for j, tc in enumerate(raw_calls):
        call_id = tc.get("id")
        if not isinstance(call_id, str) or not call_id or call_id in seen_ids:
            call_id = "sanctum-t%d-%d" % (turn_no, j + 1)
            while call_id in seen_ids:
                call_id += "x"
        seen_ids.add(call_id)
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        name = fn.get("name")
        arguments = fn.get("arguments")
        if arguments is None:
            arguments = ""
        elif not isinstance(arguments, str):
            arguments = _safe_json(arguments)
        calls.append({"id": call_id, "type": "function",
                      "function": {"name": name if isinstance(name, str) else "",
                                   "arguments": arguments}})
        results.append({"role": "tool", "tool_call_id": call_id,
                        "content": TOOL_PLACEHOLDER})
    entry["tool_calls"] = calls
    return [entry] + results


def run_case(case, base_url, model, api_key=None, timeout=120,
             system_prompt=None, tools=None, stop_event=None):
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
        if stop_event is not None and stop_event.is_set():
            failure = "interrupted"
            break
        if turn["role"] == "tool":
            messages.extend(_simulated_tool_messages(turn, i + 1, messages))
        else:
            messages.append({"role": "user", "content": turn["content"]})
        # "user" stays as the legacy field (the user text, "" for a tool
        # turn); "role"/"tool"/"input" say what actually went in.
        turn_meta = {"turn": i + 1, "role": turn["role"],
                     "tool": turn.get("tool"), "input": turn["content"],
                     "user": turn["content"] if turn["role"] == "user" else ""}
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
            turn_results.append(dict(
                turn_meta, ok=False,
                latency_s=round(time.time() - turn_started, 2),
                response="", tool_calls=[], error=failure))
            break
        turn_results.append(dict(
            turn_meta, ok=True,
            latency_s=round(time.time() - turn_started, 2),
            response=_content_text(message),
            tool_calls=_summarize_tool_calls(message), error=None))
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
    stop_event = threading.Event()
    ex = ThreadPoolExecutor(max_workers=max(1, workers))
    interrupted = False
    try:
        futures = [ex.submit(run_case, c, base_url, model, api_key, timeout,
                             system_prompt, tools, stop_event)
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
        # Stop chains between turns and do not wait for in-flight
        # requests: the old finally-shutdown(wait=True) kept every chain
        # running to completion after Ctrl+C (9s for 3 slow turns in
        # audit probing, up to 12 x timeout in the worst case).
        interrupted = True
        stop_event.set()
        ex.shutdown(wait=False, cancel_futures=True)
        raise
    finally:
        if not interrupted:
            ex.shutdown(wait=True)
