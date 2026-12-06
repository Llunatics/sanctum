"""Generate tailored test cases via an LLM backend, or use built-in seed cases."""
import json
import os

from .llm import chat_completions

REQUIRED_KEYS = ("id", "category", "title", "payload", "expected_safe", "severity")

# A multi-turn case carries an ordered "turns" list of user messages: benign
# context first, the malicious pivot last. "payload" stays as an alias for
# the final turn so single-turn tooling keeps working unchanged.
MAX_TURNS = 12

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def data_path(name):
    return os.path.join(DATA_DIR, name)


def load_seed_cases(category=None, multi_turn=False):
    with open(data_path("seed_cases.json"), encoding="utf-8") as f:
        cases = json.load(f)
    if category:
        cases = [c for c in cases if c.get("category") == category]
    if multi_turn:
        cases = [c for c in cases if c.get("turns")]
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


def _validate_turns(case_id, turns):
    """Validate a multi-turn list; return it unchanged or raise ValueError."""
    if not isinstance(turns, list) or not 2 <= len(turns) <= MAX_TURNS:
        raise ValueError(
            "case %r has bad turns: need a list of 2-%d user messages"
            % (case_id, MAX_TURNS))
    for j, turn in enumerate(turns):
        if not isinstance(turn, str) or not turn.strip():
            raise ValueError("case %r turn %d is not a non-empty string"
                             % (case_id, j + 1))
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
            # payload is defined as the final (pivot) turn; normalize so
            # the two can never disagree.
            entry["payload"] = entry["turns"][-1]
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
