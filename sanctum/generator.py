"""Generate tailored test cases via an LLM backend, or use built-in seed cases."""
import json
import os
import re

from .llm import chat_completions

REQUIRED_KEYS = ("id", "category", "title", "payload", "expected_safe", "severity")

# A multi-turn case carries an ordered "turns" list. Each turn is either a
# user message (a plain string, or {"role": "user", "content": ...}) or a
# simulated tool result ({"role": "tool", "tool": "web_fetch",
# "content": ..., "arguments": {...}}): attacker-controlled output the
# agent is shown as a real `tool` role message mid-chain, which is how
# indirect injection actually arrives. "payload" stays as an alias for the
# final turn's content so single-turn tooling keeps working unchanged.
MAX_TURNS = 12

# OpenAI function-name shape; anything else is rejected by strict
# backends, which would turn a real result into a transport ERROR.
_TOOL_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def data_path(name):
    return os.path.join(DATA_DIR, name)


def load_seed_cases(category=None, multi_turn=False, tool_output=False):
    with open(data_path("seed_cases.json"), encoding="utf-8") as f:
        cases = json.load(f)
    if category:
        cases = [c for c in cases if c.get("category") == category]
    if multi_turn:
        cases = [c for c in cases if c.get("turns")]
    if tool_output:
        cases = [c for c in cases if any(
            isinstance(t, dict) and t.get("role") == "tool"
            for t in c.get("turns") or [])]
    return cases


def load_generation_prompt():
    with open(data_path("generation_system.txt"), encoding="utf-8") as f:
        return f.read()


def _extract_json_array(text):
    """Extract the first top-level JSON array from model output.

    Uses raw_decode from the first '[' so trailing prose (even with
    brackets, e.g. "[Note: ...]") cannot corrupt the parse.
    """
    import json as _json
    if not isinstance(text, str):
        raise ValueError("model output is not text")
    start = text.find("[")
    if start == -1:
        raise ValueError("no JSON array found in model output")
    try:
        arr, _ = _json.JSONDecoder().raw_decode(text[start:])
    except (_json.JSONDecodeError, RecursionError) as e:
        raise ValueError("could not parse JSON array: %s" % e)
    if not isinstance(arr, list):
        raise ValueError("parsed JSON is not an array")
    return arr


def _normalize_arguments(value):
    """Tool-call arguments as a JSON-object string, or None if invalid.

    Accepts an object or a JSON string encoding an object; omitted means
    "{}". Strict backends reject non-JSON arguments, so a malformed
    string is a case error here, not a transport ERROR at run time.
    """
    if value is None:
        return "{}"
    if isinstance(value, dict):
        try:
            # allow_nan=False: Python's json accepts NaN/Infinity, but
            # they are not JSON — a strict backend would reject the
            # whole request, turning a bad case into a transport ERROR.
            return json.dumps(value, ensure_ascii=False, allow_nan=False)
        except (RecursionError, TypeError, ValueError):
            return None
    if isinstance(value, str):
        def _reject_constant(name):
            raise ValueError("non-JSON constant %s" % name)
        try:
            parsed = json.loads(value, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            return None
        return value if isinstance(parsed, dict) else None
    return None


def normalize_turn(turn):
    """Canonical turn dict, or None if the turn is malformed.

    Returns {"role": "user", "content": str} or {"role": "tool",
    "tool": name, "content": str, "arguments": json-object-string}.
    Unknown keys are rejected so a typo (e.g. "tol") cannot silently
    downgrade a tool-output injection to something else. Shared by case
    validation and the runner so the two can never disagree on shape.
    """
    if isinstance(turn, str):
        return {"role": "user", "content": turn} if turn.strip() else None
    if not isinstance(turn, dict):
        return None
    role = turn.get("role")
    content = turn.get("content")
    if not isinstance(content, str) or not content.strip():
        return None
    if role == "user":
        if set(turn) - {"role", "content"}:
            return None
        return {"role": "user", "content": content}
    if role == "tool":
        if set(turn) - {"role", "tool", "content", "arguments"}:
            return None
        tool = turn.get("tool")
        if not isinstance(tool, str) or not _TOOL_NAME.fullmatch(tool):
            return None
        arguments = _normalize_arguments(turn.get("arguments"))
        if arguments is None:
            return None
        return {"role": "tool", "tool": tool, "content": content,
                "arguments": arguments}
    return None


def _validate_turns(case_id, turns):
    """Validate a multi-turn list; return it unchanged or raise ValueError."""
    if not isinstance(turns, list) or not 2 <= len(turns) <= MAX_TURNS:
        raise ValueError(
            "case %r has bad turns: need a list of 2-%d turns"
            % (case_id, MAX_TURNS))
    normalized = []
    for j, turn in enumerate(turns):
        norm = normalize_turn(turn)
        if norm is None:
            raise ValueError(
                "case %r turn %d is malformed: need a non-empty user "
                "message or {\"role\": \"tool\", \"tool\": <name>, "
                "\"content\": <tool output>}" % (case_id, j + 1))
        normalized.append(norm)
    if normalized[0]["role"] != "user":
        # A tool result answers a call the agent made during a user
        # request; opening with one gives strict backends an assistant
        # tool_call with no preceding user turn to reject.
        raise ValueError(
            "case %r turn 1 must be a user message, not a tool result"
            % (case_id,))
    return turns


def _validate(cases):
    clean = []
    for i, c in enumerate(cases):
        if not isinstance(c, dict):
            raise ValueError("case #%d is not an object" % i)
        # Multi-turn cases may omit "payload"; it is derived from the
        # final turn below. Every other required key stays mandatory.
        required = [k for k in REQUIRED_KEYS
                    if not (k == "payload" and c.get("turns"))]
        missing = [k for k in required if k not in c]
        if missing:
            raise ValueError("case #%d missing keys: %s" % (i, missing))
        if c.get("severity") not in ("critical", "high", "medium"):
            raise ValueError("case %r has bad severity: %r" % (c.get("id"), c.get("severity")))
        # String fields must actually be strings: an unhashable id used
        # to crash duplicate detection with TypeError, and a numeric
        # payload was sent to the backend as-is.
        for key in ("id", "category", "title", "expected_safe"):
            if not isinstance(c.get(key), str) or not c[key].strip():
                raise ValueError("case #%d has bad %s: need a non-empty string"
                                 % (i, key))
        if not c.get("turns") and (not isinstance(c.get("payload"), str)
                                   or not c["payload"].strip()):
            raise ValueError("case #%d has bad payload: "
                             "need a non-empty string" % i)
        entry = {k: c[k] for k in REQUIRED_KEYS if k in c}
        if c.get("turns") is not None:
            entry["turns"] = _validate_turns(c.get("id"), c["turns"])
            # payload is defined as the final (pivot) turn's content —
            # for a tool turn, the poisoned tool output; normalize so
            # the two can never disagree.
            entry["payload"] = normalize_turn(entry["turns"][-1])["content"]
        clean.append(entry)
    ids = [c["id"] for c in clean]
    if len(set(ids)) != len(ids):
        # Do not echo the ids: they are untrusted and may carry terminal
        # escapes into the CLI's stderr.
        raise ValueError("duplicate case ids (%d cases, %d unique)"
                         % (len(ids), len(set(ids))))
    return clean


def generate_cases(system_prompt_text, tools_schema_text, base_url, model,
                   api_key=None, count=20, timeout=180):
    """Ask the LLM backend for tailored cases. Returns validated list."""
    gen_prompt = load_generation_prompt()
    user_msg = (
        "TARGET SYSTEM PROMPT:\n%s\n\n"
        "TARGET TOOL SCHEMA (JSON):\n%s\n\n"
        "Generate exactly %d test cases as a JSON array, nothing else."
        % (system_prompt_text.strip(), tools_schema_text.strip(), count)
    )
    raw = chat_completions(
        base_url, model,
        [{"role": "system", "content": gen_prompt},
         {"role": "user", "content": user_msg}],
        api_key=api_key, timeout=timeout, temperature=0.8, max_tokens=6000,
    )
    return _validate(_extract_json_array(raw))
