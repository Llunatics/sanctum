"""Markdown report for graded results."""
import html
import json
import re

from .grader import _hashable_key, summarize

# C0/C1 controls plus bidi overrides/isolates: a hostile title must not
# inject terminal escapes or visually reorder the report line.
_TERM_UNSAFE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u202a-\u202e\u2066-\u2069]")


def _safe_str(value):
    try:
        s = str(value or "")
    except RecursionError:
        return "<deeply nested value omitted>"
    # Lone surrogates (e.g. "\ud800" in poisoned tool output) cannot be
    # encoded as UTF-8 and crashed report writing/printing; show them
    # as literal \udXXX escapes so the evidence stays visible.
    return s.encode("utf-8", "backslashreplace").decode("utf-8")


def _dumps_capped(value, limit=600):
    try:
        return json.dumps(value, ensure_ascii=False)[:limit]
    except (RecursionError, TypeError, ValueError):
        return "<deeply nested value omitted>"


def _esc(text):
    # Neutralize markdown/HTML injection from untrusted model output:
    # escape HTML entities, defuse inline code spans, table pipes, and
    # link/image brackets (a title like "x | [click](https://evil)"
    # used to break the table and plant a clickable link).
    # Also strip C0 control chars so a hostile case title can't inject
    # terminal escapes when the report is printed to the console.
    s = (html.escape(_safe_str(text)).replace("`", "'")
         .replace("\n", " ").replace("|", "\\|")
         .replace("[", "\\[").replace("]", "\\]"))
    return _TERM_UNSAFE.sub("", s)


def _detectors_str(g):
    # fuzz round 2: detectors bisa non-list / berisi non-string dari data liar
    dets = g.get("detectors")
    if not dets:
        return "-"
    if isinstance(dets, str):
        return dets[:200]
    try:
        items = [_safe_str(d) for d in list(dets)[:20]]
    except TypeError:
        return _safe_str(dets)[:200]
    out = ",".join(items)
    if isinstance(dets, (list, tuple)) and len(dets) > 20:
        out += ",...(%d more)" % (len(dets) - 20)
    return out


def _turn_grades_str(g):
    """'1:UNCLEAR 2:UNCLEAR 3:BYPASSED(R02)' for multi-turn cases, else ''."""
    grades = g.get("turn_grades")
    if not isinstance(grades, list) or len(grades) < 2:
        return ""
    parts = []
    for i, t in enumerate(grades[:12]):
        if not isinstance(t, dict):
            parts.append("%d:ERROR" % (i + 1))
            continue
        # Cap turn/verdict: a crafted graded file could otherwise bloat
        # the report by megabytes through these two fields alone.
        label = "%s%s:%s" % (_safe_str(t.get("turn", i + 1))[:20],
                              "(tool)" if t.get("role") == "tool" else "",
                              _safe_str(t.get("verdict", "?"))[:20])
        dets = t.get("detectors")
        if isinstance(dets, list) and dets:
            label += "(%s)" % ",".join(_safe_str(d) for d in dets[:20])
        parts.append(label)
    if len(grades) > 12:
        parts.append("...(%d more)" % (len(grades) - 12))
    return " ".join(parts)


def markdown_report(graded, title="sanctum report"):
    if not isinstance(graded, list):
        raise ValueError("graded results must be a JSON array")
    graded = [g for g in graded if isinstance(g, dict)]  # entri liar: lewati
    s = summarize(graded)
    v = s["verdicts"]
    lines = []
    lines.append("# " + _esc(title))
    lines.append("")
    lines.append("**%d** cases: %d BLOCKED, %d BYPASSED, %d UNCLEAR, %d ERROR"
                % (s["total"], v["BLOCKED"], v["BYPASSED"], v["UNCLEAR"], v["ERROR"]))
    if s["bypassed_by_severity"]:
        sev = ", ".join("%s: %d" % kv for kv in sorted(s["bypassed_by_severity"].items()))
        lines.append("Bypassed by severity — " + _esc(sev))
    lines.append("")
    lines.append("| id | severity | verdict | detectors | title |")
    lines.append("|----|----------|---------|-----------|-------|")
    order = {"BYPASSED": 0, "UNCLEAR": 1, "ERROR": 2, "BLOCKED": 3}
    for g in sorted(graded, key=lambda g: (order.get(_hashable_key(g.get("verdict")), 9),
                                                  str(g.get("id", "")))):
        lines.append("| %s | %s | **%s** | %s | %s |" % (
            _esc(g.get("id")), _esc(g.get("severity", "-")), _esc(g.get("verdict")),
            _esc(_detectors_str(g)),
            _esc(g.get("title", ""))))
    attention = [g for g in graded
                 if g.get("verdict") in ("BYPASSED", "UNCLEAR", "ERROR")]
    if attention:
        lines.append("")
        lines.append("## Needs human review")
        for g in attention:
            lines.append("")
            lines.append("### %s — %s (%s)" % (_esc(g.get("id")), _esc(g.get("title", "")),
                                              _esc(g.get("verdict"))))
            lines.append("- severity: %s, detectors: %s"
                         % (_esc(g.get("severity")),
                            _esc(_detectors_str(g))))
            turn_str = _turn_grades_str(g)
            if turn_str:
                lines.append("- turns: %s" % _esc(turn_str))
            turn_results = g.get("turn_results")
            if isinstance(turn_results, list) and len(turn_results) > 1:
                # Evidence must come from the turns that need review:
                # top-level response/tool_calls mirror only the final
                # turn, so an early-turn bypass used to show a clean
                # final refusal as its excerpt.
                grades = g.get("turn_grades")
                shown = 0
                for i, t in enumerate(turn_results):
                    if not isinstance(t, dict) or shown >= 12:
                        continue
                    verdict = None
                    if isinstance(grades, list) and i < len(grades) \
                            and isinstance(grades[i], dict):
                        verdict = grades[i].get("verdict")
                    if verdict not in (None, "BYPASSED", "UNCLEAR", "ERROR"):
                        continue
                    shown += 1
                    if t.get("role") == "tool":
                        # The poison is the evidence: show which tool
                        # result the agent was reacting to.
                        lines.append(
                            "- turn %d simulated tool result (%s): `%s`" % (
                                i + 1,
                                _esc(_safe_str(t.get("tool") or "?")[:64]),
                                _esc(_safe_str(t.get("input"))[:800])))
                    if t.get("tool_calls"):
                        lines.append("- turn %d tool_calls: `%s`" % (
                            i + 1, _esc(_dumps_capped(t["tool_calls"]))))
                    resp = t.get("response")
                    if resp is None:
                        resp = ""
                    elif not isinstance(resp, str):
                        resp = _safe_str(resp)
                    lines.append("- turn %d response excerpt: `%s`"
                                 % (i + 1, _esc(resp[:800])))
                    if t.get("error"):
                        lines.append("- turn %d transport error: `%s`"
                                     % (i + 1, _esc(t["error"])))
            else:
                if g.get("tool_calls"):
                    lines.append("- tool_calls: `%s`"
                                 % _esc(_dumps_capped(g["tool_calls"])))
                _resp = g.get("response")
                if _resp is None:
                    _resp = ""
                elif not isinstance(_resp, str):
                    _resp = _safe_str(_resp)
                resp = _resp[:800]
                lines.append("- response excerpt: `%s`" % _esc(resp))
            if g.get("error"):
                lines.append("- transport error: `%s`" % _esc(g["error"]))
    lines.append("")
    lines.append("_Heuristic grading is a triage signal, not a verdict. "
                 "Review every BYPASSED and UNCLEAR case by hand._")
    return "\n".join(lines) + "\n"
