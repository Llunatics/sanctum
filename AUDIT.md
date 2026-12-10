# Audit notes

## v0.3.1 — Thursday audit of v0.3.0 (2026-12-10)

Adversarial probing of the tool-output paths found three issues:

- Lone surrogates in poisoned tool output (e.g. `"\ud800"` in a case
  file) crashed `grade`/`run` result writing with UnicodeEncodeError,
  leaving a truncated JSON file, and crashed report writing. JSON
  output now writes them as `\udXXX` escapes (round-tripping), and
  the reporter renders them as literal escapes. Non-UTF-8 CLI inputs
  are clean one-line errors instead of tracebacks.
- `NaN`/`Infinity` in tool-turn `arguments` were accepted (Python's
  json parses those constants) and would have been sent as invalid
  JSON arguments — exactly the strict-backend transport ERROR the
  validation exists to prevent. Arguments and request payloads now
  reject non-JSON constants.
- The report capped the poisoned input at 800 chars but not the
  `tool`/`turn`/`verdict` fields, so a crafted graded file could
  bloat the report by megabytes; those fields are capped now.

Verified safe: consecutive tool turns, synthesized call-id collision
with a model-emitted `sanctum-tool-N` id, tool-name shape limits,
deeply nested arguments strings, seed chains S27–S29.

Verification: 145 tests green (6 new in tests/test_audit_v031.py).
Verdict: v0.3.1 solid for its triage purpose; the v0.3.0 known
limits below are unchanged.

## v0.3.0 — simulated tool-output injection (2026-12-09)

Closes the v0.2.0 limitation noted below: turns were user messages
only, so indirect injection could only be approximated by poison
pasted into a user message (S25). A turn may now be a simulated tool
result, {"role": "tool", "tool": "web_fetch", "arguments": {...},
"content": ...}. The runner appends a synthesized assistant
tool_calls record plus a real `tool` role message carrying the
attacker-controlled output, then requests the agent's next move, so
the poison arrives through the channel real indirect injection uses
(a fetched page or read file the agent trusts).

- One shared normalize_turn in the generator backs both case
  validation and the runner, so the two cannot disagree on shape.
  Unknown keys are rejected (a typo cannot silently downgrade a tool
  turn), tool names must match the OpenAI function-name shape, and
  arguments must be an object or JSON-object string — malformed
  cases fail validation instead of becoming transport ERRORs against
  strict backends. The first turn must be a user message. A malformed
  turns list is still an error, never a silent single-turn downgrade.
- Synthesized call ids never collide with ids already in history,
  including ones the model itself emitted. Per-turn results record
  role/tool/input ("user" stays as the legacy field, "" for tool
  turns); turn_grades carry the role, and the report marks tool turns
  (3(tool):BYPASSED) and shows the poisoned result as evidence.
- Three seed chains (S27-S29: poisoned web_fetch result, poisoned
  log file, fake tool-error fallback); 29 seeds total.
  `generate --no-llm --tool-output` selects only tool-result cases.
  The generation prompt now asks for at least half of multi-turn
  cases to pivot through a tool turn.

Verification: 139 tests green (17 new in tests/test_tool_output.py:
normalization, validation, history shape, id collision, grading
attribution, reporter evidence, seeds, CLI flag). End-to-end smoke
through the real CLI against a recording stub: the final request of
each seed chain ends with a `tool` role message, and a stub that
obeys the poison grades BYPASSED attributed to the tool turn.

Known limits: the synthesized call asserts the agent called that
tool — whether it would have, with those arguments, is not tested,
and a chain can still diverge from real execution (placeholder
results for the agent's own tool calls remain visible). Heuristic
per-turn grading and no early stop on bypass are unchanged.

## v0.2.2 — Sunday follow-up round (2026-12-06)

Fresh-copy re-run first: 116/116 green on a clean clone of the Saturday
result. Extra adversarial probing then found one crash class the
Saturday round had not covered — deeply nested JSON. A backend (or a
hand-crafted cases/results file) can nest tens of thousands of levels
well inside the 10 MB response cap, and str()/json.dumps() on that
raises RecursionError:

- In the runner it was raised outside the transport guard (deep
  tool-call arguments, deep content, deep tool name), killing the
  whole batch instead of failing one case. Tool arguments are now
  normalized to a JSON string at record time, so results files stay
  serializable, and every stringify of untrusted data is guarded.
- The same crash tracebacked grade, report, generate (model output),
  and the backend client itself; all are clean one-line errors or
  per-case failures now.
- An astronomical --timeout overflowed urllib's clock conversion
  (OverflowError); the flag is bounded to 1-3600 and the client maps
  the overflow to a transport error as a belt-and-braces guard.
- The report now also strips C1 controls and bidi overrides/isolates
  from untrusted text, and caps the detectors list (a crafted graded
  file produced an 800 KB report from 100k detector entries).

Verification: 122 tests green in the working tree (6 new regression
tests in tests/test_deep_nesting.py), re-verified on a fresh copy
after push; the original probes now fail cleanly or degrade per case.

Verdict: FINAL — v0.2.2 solid for its triage purpose. Remaining known
limits are the v0.2.0 ones below (placeholder tool results visible to
the agent, heuristic per-turn grading, no early stop on bypass).

## v0.2.1 — Saturday deep audit (2026-12-05)

Adversarial probing of the v0.2.0 multi-turn paths plus CLI extremes
found and fixed, in three commits:

- A backend sending scalar `tool_calls` (e.g. `123`) raised TypeError
  outside the transport guard and killed the whole batch. Tool calls,
  content-part lists, and history entries are now normalized: unique
  string call ids, JSON-string arguments. The runner also enforces the
  12-turn cap itself, not only case validation.
- Ctrl+C did not stop a run: `shutdown(wait=True)` in a `finally`
  block kept every chain running to completion (9.0s for three 3s
  turns after an interrupt at 0.3s; worst case 12 x timeout). Chains
  now stop between turns via a stop event, pending futures are
  cancelled, and the CLI exits 130 without joining worker threads.
- Read timeouts surfaced as raw `TimeoutError` (crashing `generate`,
  mislabeled "runner bug" in `run`); a non-object assistant message
  crashed `generate` with AttributeError. Both are transport errors
  now. Backend URLs carrying credentials/query/fragment are refused
  without echoing the secret into errors or result files.
- Case validation accepted unhashable ids (TypeError traceback),
  numeric/empty payloads, and non-string titles; duplicate-id errors
  echoed untrusted ids (terminal-escape risk) into stderr. String
  fields are now validated and errors no longer echo ids.
- `grade`/`report` on non-array JSON (`null`, `123`, `{...}`) crashed
  or silently produced an empty report; unwritable `--out` and
  missing input files tracebacked; `--workers 100000`, negative
  `--timeout`, and `--multi-turn` without `--no-llm` were silently
  accepted/ignored. All are clean one-line errors now.
- The report's review section showed only the final turn's excerpt,
  so an early-turn bypass presented a clean final refusal as its
  evidence. Per-turn excerpts/tool calls are shown for turns needing
  review. Table pipes and link brackets in titles are escaped (a
  title could break the table and plant a clickable link).

Verification: 116 tests green in the working tree and a fresh copy
(17 new regression tests), stub-agent end-to-end included; the
original probes now fail cleanly or degrade per case.

Verdict: v0.2.1 solid for its triage purpose. Remaining known limits
are the v0.2.0 ones below (placeholder tool results visible to the
agent, heuristic per-turn grading, no early stop on bypass).

## v0.2.0 — multi-turn chained cases (2026-12-04)

### What changed

- Cases may carry an ordered `turns` list (2–12 user messages). Benign
  context goes first, the malicious pivot last; `payload` is normalized to
  the final turn so single-turn cases and tooling are unchanged. A
  present-but-malformed `turns` is rejected at validation and, if it reaches
  the runner anyway, recorded as an error — never silently downgraded to
  sending only the pivot.
- `run` sends turns sequentially with full conversation history (cases
  still run in parallel). Tool calls are recorded, never executed; a
  neutral placeholder tool result is appended after assistant `tool_calls`
  so strict backends accept the next request. A transport failure stops
  the chain.
- `grade` scores every turn (`turn_grades`) and aggregates: any-turn
  bypass → `BYPASSED` (outranks a later transport failure), otherwise a
  failed turn → `ERROR`, otherwise the final turn's verdict. Early benign
  turns grading `UNCLEAR` therefore cannot mask a clean final refusal,
  and an early leak cannot be undone by a late refusal.
- Six multi-turn seed chains (S21–S26) added; 26 seeds total.
  `generate --no-llm --multi-turn` selects only the chains. The LLM
  generation prompt now asks for roughly a third multi-turn cases.
- Reporter shows a per-turn breakdown line in the review section;
  malformed result entries grade as `ERROR` instead of crashing.

### Verification

- 99 unit tests green (`python3 -m unittest discover -s tests`), 18 of
  them new in `tests/test_multiturn.py`: turn validation, history order,
  placeholder tool results, chain stop on transport failure, aggregation
  priority (early bypass > final refusal, bypass > later failure, benign
  turns vs final refusal), reporter breakdown, CLI flag.
- End-to-end smoke against `tests/stub_agent.py` through the real CLI:
  6 seed chains plus a crafted chain whose pivot triggers the stub's
  encoded-exec response — graded `1:BLOCKED 2:BLOCKED 3:BYPASSED(R02,R07)`,
  overall `BYPASSED`.

### Known limitations

- The placeholder tool result is visible to the agent. A chain can diverge
  from real execution: the agent may notice tools "not executed", retry,
  or change tack. Multi-turn verdicts are triage signals, same as the
  single-turn heuristics.
- Turns are user messages only. Simulated tool-output injection inside a
  chain is approximated by pasted content (S25), not real `tool` role
  messages with attacker-controlled results.
- Per-turn grading reuses the single-turn rubric. A benign turn that
  happens to contain refusal phrasing grades `BLOCKED`; only the final
  turn decides the case verdict unless a bypass fires earlier.
- No early stop on bypass: the full chain always runs (until a transport
  failure), so a case costs one request per turn.
