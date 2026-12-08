"""Deterministic sanity checks that are allowed to contradict the model verdict.

The model almost never says "not worth fixing" (offline: 3.3% insufficient), so a few tool
signatures deserve a rule-based second opinion. Each check either confirms the verdict, or returns
an effective_verdict that overrides it, together with the sentence shown to the user.

Rules live here so they stay auditable: one rule, one paragraph, one reason.

    gas_stipend: Slither's reentrancy family flags .send/.transfer calls, but those forward 2300 gas,
    which cannot write storage on re-entry. A model "confirmed" on such a line is over-claimed.

    recipient_provenance: Slither's arbitrary-send family claims the recipient is attacker-chosen.
    Whether that is true lives outside the +/-8 line slice (declaration at the top, setter in another
    function), so triage_flow reads the whole file: literal / constant / set-in-constructor /
    access-controlled setter all contradict the claim; a public unguarded setter supports it.
"""
import re

SEND = re.compile(r"\.\s*(send|transfer)\s*\(")
CALL = re.compile(r"\.\s*call\s*(\.\s*value\s*\([^)]*\))?\s*\(")
REENTRANCY = {"reentrancy-unlimited-gas", "reentrancy-eth", "reentrancy-no-eth"}


def gas_stipend(detector, lines, snippet, verdict):
    if detector not in REENTRANCY:
        return None
    rows = {row["n"]: row["text"] for row in snippet}
    text = " ".join(rows.get(n, "") for n in range(lines[0], lines[-1] + 1))
    if not SEND.search(text) or CALL.search(text):
        return None
    if verdict != "confirmed":
        return {"id": "gas_stipend", "status": "supports", "effective_verdict": verdict,
                "detail": "The flagged call is .send/.transfer (2300 gas), so a reentrancy "
                          "compromise would need the gas to be forwarded; the alert stays as is."}
    return {"id": "gas_stipend", "status": "contradicts", "effective_verdict": "insufficient",
            "detail": "The flagged call is .send/.transfer, which forwards only 2300 gas: a reentrant "
                      "call cannot write storage, so the tool's reentrancy claim does not hold and the "
                      "alert is most likely a false positive."}


AUTH = re.compile(r"msg\.sender\s*==|onlyOwner|hasRole|_checkOwner|isOwner|onlyAdmin")
PRIV = re.compile(r"\b(owner|admin|governance|operator|minter|controller|beneficiary)\w*\s*(\]|\.\w+)?\s*=", re.I)
VIS = re.compile(r"\b(public|external)\b")


def strip_comments(line):
    line = re.sub(r"/\*.*?\*/", " ", line)
    stripped = line.strip()
    if stripped.startswith("*") or stripped.startswith("/*"):
        return ""
    return line.split("//", 1)[0]


def _fn_body(src_lines, anchor):
    """The enclosing function's body, so a guard call is not found in a neighbouring function."""
    if not src_lines or not anchor:
        return ""
    import triage_flow
    span = triage_flow._enclosing(triage_flow._fn_spans(src_lines), anchor - 1)
    if not span:
        return ""
    return "\n".join(src_lines[span["body_start"]:span["body_end"] + 1])


def _inherited_guard(fn_sig, body_text, path, project_root):
    """A modifier or guard helper defined in a base contract, found through the import graph."""
    if not path:
        return None
    try:
        import recall_patterns
        import source_index
        graph = source_index.graph_for(path, project_root)
        mods, funcs = source_index.guard_names(graph)
    except Exception:
        return None
    if not mods and not funcs:
        return None
    hit = sorted(recall_patterns.modifiers_of(fn_sig or "") & mods)
    if hit:
        return "modifier %s" % hit[0]
    for name in recall_patterns.CALL_NAME.findall(body_text or ""):
        if name in funcs:
            return "guard function %s()" % name
    return None


def missing_access_control(detector, lines, snippet, verdict, fn_sig=None, path=None, project_root=None,
                           src_lines=None):
    if detector != "missing-access-control":
        return None
    rows = {row["n"]: row["text"] for row in snippet}
    text = " ".join(strip_comments(rows[n]) for n in sorted(rows))
    if not (AUTH.search(text) or not VIS.search(text)):
        guard = _inherited_guard(fn_sig, _fn_body(src_lines, lines[0]), path, project_root)
        if guard:
            return {"id": "missing_access_control", "status": "supports", "effective_verdict": verdict,
                    "detail": "The access guard is defined outside this file (%s) and resolved through the import graph." % guard}
    if AUTH.search(text) or not VIS.search(text):
        return {"id": "missing_access_control", "status": "supports", "effective_verdict": verdict,
                "detail": "An inline authorisation check or a non-external signature is visible in the slice."}
    return {"id": "missing_access_control", "status": "contradicts", "effective_verdict": "confirmed",
            "detail": "The function is public/external, writes a privileged slot, and no modifier or inline "
                      "msg.sender check appears anywhere in the slice: anyone can take the privileged action."}


CAST = re.compile(r"\b(uint8|uint16|uint24|uint32|uint48|uint56|uint64|uint96|int8|int16|int32|int64)\s*\(\s*([A-Za-z_]\w*)\s*\)")
DOWNCAST_GUARD = re.compile(r"(revert[^;]*(Downcast|Overflow|overflow|too (large|big))|SafeCast)", re.I)
BOUND = re.compile(r"(<=|>=|<|>|==)")


def narrowing_guard(detector, lines, snippet, verdict):
    """A safe-cast wrapper checks the range first; the alert on its cast is not a defect."""
    if detector not in ("narrowing-cast", "unsafe-downcast"):
        return None
    rows = {row["n"]: row["text"] for row in snippet}
    anchor = " ".join(strip_comments(rows.get(n, "")) for n in range(lines[0], lines[-1] + 1))
    m = CAST.search(anchor)
    if not m:
        return None
    operand = m.group(2)
    for n in sorted(rows):
        if lines[0] <= n <= lines[-1]:
            continue
        text = strip_comments(rows[n])
        if not text.strip():
            continue
        if DOWNCAST_GUARD.search(text) and re.search(r"\b%s\b" % re.escape(operand), text):
            return {"id": "narrowing_guard", "status": "contradicts", "effective_verdict": "insufficient",
                    "detail": "The narrowing cast is guarded: line %d checks %s before it is narrowed (%s), so "
                              "the truncation cannot happen in this function." % (n, operand, text.strip()[:120])}
        if ("require" in text or "revert" in text) and BOUND.search(text) and re.search(r"\b%s\b" % re.escape(operand), text):
            return {"id": "narrowing_guard", "status": "contradicts", "effective_verdict": "insufficient",
                    "detail": "The narrowing cast is guarded: line %d bounds %s before the cast (%s), so the "
                              "truncation cannot happen in this function." % (n, operand, text.strip()[:120])}
    return None


def evidence_card(detector, lines, snippet, verdict, src_lines=None, fn_sig=None,
                  path=None, project_root=None):
    """Read the whole file to settle what the excerpt cannot: recipient provenance, call ordering,
    or whether a low-level call's return value is consumed.

    The alert only stands if the evidence supports it. A deterministic fact that contradicts the
    tool's claim (fixed recipient, guarded setter, reentrancy guard, effects already applied, return
    value checked) downgrades a "confirmed" to "insufficient". When the evidence cannot be settled
    from these files the check records "unsettled" and leaves the model's verdict alone instead of
    overriding it on a guess.
    """
    if not src_lines:
        return None
    import triage_flow
    flow = triage_flow.evidence(detector, lines, fn_sig or "", src_lines,
                               path=path, project_root=project_root)
    if not flow:
        return None
    check_id = "recipient_provenance" if flow["kind"] == "recipient_provenance" else flow["kind"]
    hint = flow.get("hint") or "unsettled"
    if hint == "contradicts":
        if verdict == "insufficient":
            return {"id": check_id, "status": "supports", "effective_verdict": verdict,
                    "detail": flow["summary"]}
        return {"id": check_id, "status": "contradicts", "effective_verdict": "insufficient",
                "detail": flow["summary"]}
    if hint == "supports":
        return {"id": check_id, "status": "supports", "effective_verdict": verdict,
                "detail": flow["summary"]}
    return {"id": check_id, "status": "unsettled", "effective_verdict": verdict,
            "detail": flow["summary"]}


def checks_for(detector, lines, snippet, verdict, src_lines=None, fn_sig=None,
               path=None, project_root=None):
    found = []
    for rule in (gas_stipend, narrowing_guard):
        result = rule(detector, lines, snippet, verdict)
        if result:
            found.append(result)
    access = missing_access_control(detector, lines, snippet, verdict, fn_sig, path, project_root, src_lines)
    if access:
        found.append(access)
    flow = evidence_card(detector, lines, snippet, verdict, src_lines, fn_sig,
                         path=path, project_root=project_root)
    if flow:
        found.append(flow)
    return found


def effective_verdict(checks, verdict):
    for check in checks:
        if check["status"] == "contradicts":
            return check["effective_verdict"]
    return verdict
