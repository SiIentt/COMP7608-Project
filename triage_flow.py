"""Recipient-provenance evidence for arbitrary-send alerts.

Slither's arbitrary-send-eth finding says "funds can go to an arbitrary address". Whether that holds
depends on where the recipient comes from and who can change it, and both facts usually sit outside
the +/-8 line slice the model sees: the declaration is at the top of the contract, the setter is a
different function. This module answers those two questions from the whole file, deterministically,
so the page can show the evidence instead of asking the reader to grep for it.

No model, no GPU: text only. Every field it returns is traceable to a line number.
"""
import re

import source_index
from recall_patterns import GUARD_MOD, INLINE_GUARD, modifiers_of

FUNC_RE = re.compile(r"^\s*(?:function\s+(?P<name>\w+)|(?P<ctor>constructor)|(?P<fb>fallback)|(?P<rc>receive))\b")

SEND_CALL = re.compile(
    r"(?P<expr>(?:payable|address)\s*\([^()]*\)|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*"
    r"(?P<via>call|send|transfer)\b"
)
VALUE = re.compile(r"\{\s*value\s*:\s*([^}]*)\}")
# A value-bearing call to a named function: target.donate{value: 1}(address(this)). Slither's
# arbitrary-send family covers this shape too, but the callee is not call/send/transfer.
VALUE_CALL = re.compile(
    r"(?P<expr>(?:payable|address)\s*\([^()]*\)|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*"
    r"(?P<fn>[A-Za-z_]\w*)\s*\{\s*value\s*:\s*(?P<val>[^}]*)\}")


def _locate(lines, lo, hi):
    """Find the send-like call: the alert window first, then its nearest neighbours.

    Slither's line is often the enclosing statement or the function head, not the call itself
    (a6c-0063: anchor line holds "vundflw = vundflw -10;" while the transfer sits a few lines up).
    """
    window = [(l, strip_comments(lines[l - 1])) for l in range(lo, hi + 1) if 1 <= l <= len(lines)]
    for ln, txt in window:
        found = _find_call(txt)
        if found:
            return ln, txt, found
    ring = [(l, strip_comments(lines[l - 1])) for l in range(max(1, lo - 6), min(len(lines), hi + 6) + 1)
            if not (lo <= l <= hi) and 1 <= l <= len(lines)]
    ring.sort(key=lambda pair: abs(pair[0] - lo))
    for ln, txt in ring:
        found = _find_call(txt)
        if found:
            return ln, txt, found
    return None


def _arg_tail(text, start):
    """Text between the opening call paren and its matching close."""
    depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return text[start:i]
            depth -= 1
    return text[start:]


def _find_call(anchor):
    for m in SEND_CALL.finditer(anchor):
        # token.transfer(msg.sender, 10) is an ERC20 call, not an ETH send: two arguments.
        if m.group("via") in ("transfer", "send") and "," in _arg_tail(anchor, m.end()):
            continue
        return {"expr": m.group("expr"), "via": m.group("via"), "value": None, "end": m.end()}
    m = VALUE_CALL.search(anchor)
    if m:
        return {"expr": m.group("expr"), "via": m.group("fn"), "value": m.group("val").strip()[:80],
                "end": m.end()}
    return None
LITERAL = re.compile(r"^0x[0-9a-fA-F]{6,}$")
DECL = re.compile(
    r"^\s*(?:address|I?[A-Z]\w*)\s+(?:(?:public|private|internal|immutable|constant|payable|override)\s+)*"
    r"(?P<name>[A-Za-z_]\w*)\s*[;=]"
)


def strip_comments(line):
    line = re.sub(r"/\*.*?\*/", " ", line or "")
    stripped = line.strip()
    if stripped.startswith("*") or stripped.startswith("/*"):
        return ""
    return line.split("//", 1)[0]


def _unwrap(expr):
    expr = expr.strip()
    while True:
        m = re.match(r"^(?:payable|address)\s*\((.+)\)$", expr)
        if not m:
            break
        expr = m.group(1).strip()
    return expr


def _base_name(expr):
    m = re.match(r"([A-Za-z_]\w*)", expr)
    return m.group(1) if m else ""


HEAD_RE = re.compile(
    r"^\s*(?:function\s*(?P<name>[A-Za-z_]\w*)?\s*\(|(?P<ctor>constructor)\s*\(|"
    r"(?P<fb>fallback)\s*\(|(?P<rc>receive)\s*\()"
)


def _fn_spans(lines):
    """Function spans with real brace matching.

    recall_patterns.functions() scans 14 lines ahead for "{", which swallows interface declarations
    (function balances(address) external returns (uint256);) into the next function body. Here a
    header that reaches ";" first is a declaration and is skipped.
    """
    spans = []
    n = len(lines)
    i = 0
    while i < n:
        m = HEAD_RE.match(strip_comments(lines[i]))
        if not m:
            i += 1
            continue
        name = m.group("name") or m.group("ctor") or m.group("fb") or m.group("rc") or "fallback"
        j = i
        header = ""
        brace = None
        while j < n and j < i + 12:
            text = strip_comments(lines[j])
            header += " " + text
            if ";" in text and "{" not in text:
                brace = None
                j = -1
                break
            if "{" in text:
                brace = j
                break
            j += 1
        if brace is None:
            i += 1
            continue
        depth = 0
        end = brace
        for k in range(brace, n):
            text = strip_comments(lines[k])
            depth += text.count("{") - text.count("}")
            end = k
            if depth <= 0:
                break
        spans.append({
            "name": name,
            "head": i,
            "body_start": brace,
            "body_end": end,
            "header": header,
            "vis": "public" if re.search(r"\bpublic\b", header) else (
                "external" if re.search(r"\bexternal\b", header) else (
                    "internal" if re.search(r"\binternal\b", header) else (
                        "private" if re.search(r"\bprivate\b", header) else "unknown"))),
            "guarded": bool(GUARD_MOD.search(header)) or bool(
                INLINE_GUARD.search(" ".join(lines[brace:end + 1]))),
        })
        i = end + 1
    return spans


def _enclosing(spans, idx):
    for span in spans:
        if span["head"] <= idx <= span["body_end"]:
            return span
    return None


def _assignments(name, lines, spans):
    out = []
    pat = re.compile(r"(?<![\w.])%s\s*=(?!=)" % re.escape(name))
    for idx, raw in enumerate(lines):
        text = strip_comments(raw)
        if not text.strip():
            continue
        if not pat.search(text):
            continue
        span = _enclosing(spans, idx)
        out.append({
            "line": idx + 1,
            "text": text.strip()[:160],
            "fn": span["name"] if span else "",
            "vis": span["vis"] if span else "",
            "guarded": bool(span and span["guarded"]),
            "kind": ("deploy" if span and span["name"] == "constructor" else "setter"),
        })
    return out


def _decl(name, lines, spans):
    for idx, raw in enumerate(lines):
        text = strip_comments(raw)
        if not text.strip() or text.strip().startswith("function"):
            continue
        if _enclosing(spans, idx) is not None:
            continue
        m = DECL.match(text)
        if m and m.group("name") == name:
            return {"line": idx + 1, "text": text.strip()[:160],
                    "constant": bool(re.search(r"\b(constant|immutable)\b", text))}
    return None


def _parameters(fn_sig):
    m = re.search(r"\((.*)\)", fn_sig or "")
    if not m:
        return []
    names = []
    for part in m.group(1).split(","):
        tokens = part.strip().split()
        if len(tokens) >= 2:
            names.append(tokens[-1].lstrip("_"))
            names.append(tokens[-1])
    return [n for n in names if n]


SUMMARY = {
    "open_setter": "Any caller can set {name} (line {line}, {vis} with no access control), so the recipient really is attacker-chosen.",
    "guarded_setter": "{name} can only be set by an access-controlled function (line {line}), so an unprivileged caller cannot choose the recipient.",
    "fixed_at_deploy": "{name} is only assigned in {fn} (line {line}), so the recipient is fixed before any attacker interacts with the contract.",
    "fixed_recipient": "The transfer target is a literal address, not a value the caller can choose.",
    "caller_controlled": "The transfer target is msg.sender, which the caller controls by definition.",
    "parameter": "The transfer target comes straight from a function parameter, so any caller chooses it.",
    "internal_only": "{name} is written only from internal/private code (line {line}); who can reach that path needs a call-graph, not this file.",
    "never_assigned": "No assignment to {name} appears in the scanned sources, so the setter may live in a base contract or another file.",
    "unresolved": "The recipient expression {expr} is not a name this file declares; its provenance needs the whole project.",
}


ASSIGNABLE_ZH = {
    "the caller": "调用者",
    "any caller": "任何调用者",
    "nobody": "没有人",
    "nobody after deployment": "部署后没有人",
    "an access-controlled role": "受权限控制的角色",
    "unknown": "未知",
}


def provenance(detector, lines, fn_sig, src_lines):
    """Return the recipient-provenance record for an arbitrary-send alert, or None."""
    record = _provenance(detector, lines, fn_sig, src_lines)
    if record:
        by = record["recipient"].get("assignable_by") or ""
        record["recipient"]["assignable_by_zh"] = ASSIGNABLE_ZH.get(by, by)
        state = record.get("state")
        record["hint"] = ("contradicts" if state in CONTRADICTS else
                          "supports" if state in SUPPORTS else "unsettled")
    return record


def _provenance(detector, lines, fn_sig, src_lines):
    if not detector.startswith("arbitrary-send") or not src_lines:
        return None
    lo, hi = max(1, lines[0]), min(len(src_lines), lines[-1])
    located = _locate(src_lines, lo, hi)
    if not located:
        return None
    call_line, call_text, found = located
    expr = _unwrap(found["expr"])
    via = found["via"]
    value = found["value"]
    if via == "call" and not value:
        vm = VALUE.search(call_text[found["end"] - 1:])
        if vm:
            value = vm.group(1).strip()[:80]
    name = _base_name(expr)
    spans = _fn_spans(src_lines)
    record = {
        "kind": "recipient_provenance",
        "detector": detector,
        "call": {"line": call_line, "via": via, "expr": expr, "value": value,
                 "text": call_text.strip()[:160]},
        "recipient": {"name": name, "decl": None, "assignments": [], "assignable_by": "unknown"},
        "state": "unresolved",
        "evidence_lines": [],
        "summary": "",
        "missing": None,
    }
    if name == "msg":
        record["state"] = "caller_controlled"
        record["recipient"]["assignable_by"] = "the caller"
        record["summary"] = SUMMARY["caller_controlled"]
        return record
    if LITERAL.match(expr) or re.match(r"^0x[0-9a-fA-F]{2,}$", expr):
        record["state"] = "fixed_recipient"
        record["recipient"]["assignable_by"] = "nobody"
        record["summary"] = SUMMARY["fixed_recipient"]
        return record
    decl = _decl(name, src_lines, spans)
    assigns = _assignments(name, src_lines, spans)
    record["recipient"]["decl"] = decl
    record["recipient"]["assignments"] = assigns
    record["evidence_lines"] = [record["call"]["line"]] + [a["line"] for a in assigns] + (
        [decl["line"]] if decl else [])
    params = _parameters(fn_sig)
    if not decl and name not in ("this",) and name in params:
        record["state"] = "parameter"
        record["recipient"]["assignable_by"] = "the caller"
        record["summary"] = SUMMARY["parameter"]
        return record
    if not decl and not assigns:
        record["state"] = "unresolved"
        record["recipient"]["assignable_by"] = "unknown"
        record["summary"] = SUMMARY["unresolved"].format(expr=expr)
        record["missing"] = "The recipient is not declared in the scanned file(s); open the whole project to see where it comes from."
        return record
    if decl and decl["constant"]:
        record["state"] = "fixed_recipient"
        record["recipient"]["assignable_by"] = "nobody"
        record["summary"] = SUMMARY["fixed_recipient"]
        return record
    if not assigns:
        record["state"] = "never_assigned"
        record["recipient"]["assignable_by"] = "unknown"
        record["summary"] = SUMMARY["never_assigned"].format(name=name)
        record["missing"] = "No assignment to %s in the scanned sources; a base contract or another file may set it." % name
        return record
    deploy = [a for a in assigns if a["kind"] == "deploy"]
    setters = [a for a in assigns if a["kind"] == "setter"]
    guarded = [a for a in setters if a["guarded"]]
    open_s = [a for a in setters if not a["guarded"] and a["vis"] in ("public", "external")]
    internal = [a for a in setters if not a["guarded"] and a["vis"] not in ("public", "external")]
    if not setters:
        a = deploy[0]
        record["state"] = "fixed_at_deploy"
        record["recipient"]["assignable_by"] = "nobody after deployment"
        record["summary"] = SUMMARY["fixed_at_deploy"].format(name=name, fn=a["fn"] or "the constructor", line=a["line"])
        return record
    if open_s:
        a = open_s[0]
        record["state"] = "open_setter"
        record["recipient"]["assignable_by"] = "any caller"
        record["summary"] = SUMMARY["open_setter"].format(name=name, line=a["line"], vis=a["vis"])
        return record
    if guarded and not open_s and not internal:
        a = guarded[0]
        record["state"] = "guarded_setter"
        record["recipient"]["assignable_by"] = "an access-controlled role"
        record["summary"] = SUMMARY["guarded_setter"].format(name=name, line=a["line"])
        return record
    a = (internal or guarded)[0]
    record["state"] = "internal_only"
    record["recipient"]["assignable_by"] = "unknown"
    record["summary"] = SUMMARY["internal_only"].format(name=name, line=a["line"])
    record["missing"] = "The setter for %s is not public; reachability needs a call graph or the whole project." % name
    return record


SUMMARY_ZH = {
    "open_setter": "任何调用者都能设置 {name}（第 {line} 行，{vis} 且没有任何访问控制），所以收款人确实由攻击者指定。",
    "guarded_setter": "{name} 只能由受权限保护的函数修改（第 {line} 行），普通调用者无法指定收款人。",
    "fixed_at_deploy": "{name} 只在 {fn}（第 {line} 行）赋值一次，部署后无法更改，收款人不是攻击者可选的值。",
    "fixed_recipient": "转账目标是源码里的字面地址，不是调用者能选择的值。",
    "caller_controlled": "转账目标是 msg.sender，本就由调用者控制。",
    "parameter": "转账目标直接来自函数参数，任何调用者都能指定。",
    "internal_only": "{name} 只被内部/私有代码写入（第 {line} 行）；能否被外部触达需要调用图，单文件看不出来。",
    "never_assigned": "已扫描的源码里没有对 {name} 的赋值，setter 可能在基类合约或另一个文件里。",
    "unresolved": "收款人表达式 {expr} 不是本文件声明的名字，来源需要整个工程才能确定。",
}


def summary_zh(flow):
    kind = flow.get("kind")
    args = flow.get("args") or {}
    if kind in ("reentrancy_order", "return_check", "timestamp_use", "loop_call",
                "token_return_flow", "division_precision", "origin_check", "arithmetic_safety"):
        table = {"reentrancy_order": RE_SUMMARY_ZH, "return_check": RC_SUMMARY_ZH,
                 "timestamp_use": TS_SUMMARY_ZH, "loop_call": LC_SUMMARY_ZH,
                 "token_return_flow": TR_SUMMARY_ZH, "division_precision": DP_SUMMARY_ZH,
                 "origin_check": OC_SUMMARY_ZH, "arithmetic_safety": AS_SUMMARY_ZH}[kind]
        template = table.get(flow.get("state"))
        if not template:
            return flow.get("summary") or ""
        try:
            return template.format(**{k: ("" if v is None else v) for k, v in args.items()})
        except (KeyError, IndexError):
            return flow.get("summary") or ""
    state = flow.get("state")
    template = SUMMARY_ZH.get(state)
    if not template:
        return flow.get("summary") or ""
    call = flow.get("call") or {}
    recipient = flow.get("recipient") or {}
    assigns = recipient.get("assignments") or []
    first = assigns[0] if assigns else {}
    try:
        return template.format(name=recipient.get("name") or "", line=first.get("line") or call.get("line") or "",
                               vis=first.get("vis") or "", fn=first.get("fn") or "", expr=call.get("expr") or "")
    except (KeyError, IndexError):
        return flow.get("summary") or ""


CONTRADICTS = {"fixed_at_deploy", "fixed_recipient", "guarded_setter"}
SUPPORTS = {"open_setter", "caller_controlled", "parameter"}



# --- reentrancy: is the external call followed by the state update it depends on? -----------

EXT_CALL = re.compile(
    r"\.\s*(?P<via>call|delegatecall|staticcall|callcode|send|transfer|transferFrom)\b"
    r"(?:\s*\.\s*value\s*\((?P<v1>[^)]*)\)|\s*\{\s*value\s*:\s*(?P<v2>[^}]*)\})?\s*\("
)
DECL_LOCAL = re.compile(
    r"\b(?:uint\d*|int\d*|bool|address|bytes\d*|string|var)\b(?:\s+(?:memory|storage|calldata))?\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:=|;)"
)
WRITE = re.compile(r"(?<![\w.])(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?P<op>\+=|-=|\*=|/=|=|\+\+|--)(?!=)")
DELETE = re.compile(r"\bdelete\s+(?P<name>[A-Za-z_]\w*)")
KEYWORDS = {"if", "for", "while", "return", "require", "assert", "emit", "new", "else", "delete", "bool"}
MUTEX = re.compile(r"\b(nonReentrant|nonreentrant|ReentrancyGuard|reentrancyGuard)\b")
MUTEX_BODY = re.compile(r"require\s*\(\s*!\s*(?P<name>[A-Za-z_]\w*)|require\s*\(\s*(?P<name2>[A-Za-z_]\w*)\s*==\s*false")


def mutex_assigned(name, src_lines):
    """A require(!x) only blocks re-entry if x is actually raised somewhere."""
    if not name:
        return False
    set_re = re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*=\s*(true|1(?![\d.])|!\s*false)")
    inc_re = re.compile(r"(?<![\w.])(?:" + re.escape(name) + r"\s*\+\+|\+\+\s*" + re.escape(name)
                        + r"|" + re.escape(name) + r"\s*\+=\s*1(?![\d.]))")
    for line in src_lines:
        if set_re.search(line) or inc_re.search(line):
            return True
    return False

RE_SUMMARY = {
    "guarded_by_mutex": "The function carries a reentrancy guard ({line}), so a re-entrant call is rejected before it reaches the external call.",
    "effects_before_call": "{name} is updated on line {line}, before the external call on line {call}: a re-entrant call sees the new state, which is the accepted checks-effects-interactions order.",
    "effects_after_call": "{name} is read by the external call on line {call} but only updated on line {line}, after the call returns: a re-entrant call can still see the old value.",
    "state_written_after_call": "State is written only after the external call on line {call} (line {line}); whether that double-spends depends on what the call does with the remaining state.",
    "no_state_dependency": "The value sent on line {call} is {expr}, which no state variable in this function controls; repeated calls cannot repeat the same payout.",
    "no_state_change": "This function makes an external call on line {call} without updating any state variable, so re-entry can only repeat the same effect; exploitation needs state read elsewhere.",
    "no_external_call": "No external call is visible inside the enclosing function.",
    "no_enclosing_function": "The alert line is not inside a function body this reader could parse, so ordering cannot be read here.",
    "call_in_helper": "The external call lives in the internal helper {fn} (line {line}), which this function reaches from line {call}.",
}

RE_SUMMARY_ZH = {
    "guarded_by_mutex": "该函数带重入守卫（第 {line} 行），重入调用会在到达外部调用前被拒绝。",
    "effects_before_call": "{name} 在第 {line} 行、外部调用（第 {call} 行）之前就已更新，重入时看到的是新状态，属于公认的「先改状态再调用」顺序。",
    "effects_after_call": "外部调用（第 {call} 行）使用的 {name} 直到第 {line} 行才更新，重入时仍能看到旧值。",
    "state_written_after_call": "状态只在外部调用（第 {call} 行）之后才写（第 {line} 行），是否重复得利取决于调用之后还依赖哪些状态。",
    "no_state_dependency": "第 {call} 行转出的金额是 {expr}，不受本函数任何状态变量控制，重复调用无法重复领同一笔钱。",
    "no_state_change": "该函数在第 {call} 行发起外部调用，但不更新任何状态变量，重入只能重复同样的效果；能否获利要看别处的状态读取。",
    "no_external_call": "所属函数内看不到外部调用。",
    "no_enclosing_function": "告警行不落在可解析的函数体内，单文件看不出调用顺序。",
    "call_in_helper": "外部调用在内部函数 {fn} 里（第 {line} 行），本函数在第 {call} 行调用它。",
}

RE_HINT = {
    "guarded_by_mutex": "contradicts",
    "effects_before_call": "contradicts",
    "effects_after_call": "supports",
    "state_written_after_call": "supports",
    "no_state_dependency": "unsettled",
    "no_state_change": "unsettled",
    "no_external_call": "unsettled",
    "no_enclosing_function": "unsettled",
    "call_in_helper": "unsettled",
}

RE_BADGE = {
    "guarded_by_mutex": "guarded by mutex",
    "effects_before_call": "effects before call",
    "effects_after_call": "effects after call",
    "state_written_after_call": "state written after",
    "no_state_dependency": "no state dependency",
    "no_state_change": "no state change",
    "no_external_call": "no external call",
    "no_enclosing_function": "function not parsed",
    "call_in_helper": "call in helper",
}

RE_BADGE_ZH = {
    "guarded_by_mutex": "有重入守卫",
    "effects_before_call": "先改状态再调用",
    "effects_after_call": "调用后才改状态",
    "state_written_after_call": "调用后写状态",
    "no_state_dependency": "金额不依赖状态",
    "no_state_change": "不改状态",
    "no_external_call": "无外部调用",
    "no_enclosing_function": "未解析到函数",
    "call_in_helper": "调用在内部函数",
}


def _span_for(spans, idx):
    for span in spans:
        if span["head"] <= idx <= span["body_end"]:
            return span
    return None


def _body(spans, span, src_lines):
    return [(i + 1, strip_comments(src_lines[i])) for i in range(span["body_start"], span["body_end"] + 1)]


def _locals_in(body):
    names = set()
    for _, text in body:
        for m in DECL_LOCAL.finditer(text):
            names.add(m.group("name"))
    return names


def _writes(body, skips):
    out = []
    for ln, text in body:
        if not text.strip() or ln in skips:
            continue
        m = WRITE.search(text) or DELETE.search(text)
        if not m:
            continue
        name = m.group("name")
        if name in KEYWORDS or name in skips:
            continue
        decls = {d.group("name") for d in DECL_LOCAL.finditer(text)}
        if name in decls and (m.groupdict().get("op") in ("=", None)):
            continue
        out.append({"line": ln, "name": name, "text": text.strip()[:160]})
    return out


def reentrancy_order(detector, lines, fn_sig, src_lines):
    """Call/state ordering for Slither's reentrancy family, read from the whole file."""
    if not (detector or "").startswith("reentrancy") or not src_lines:
        return None
    spans = _fn_spans(src_lines)
    anchor = max(1, min(int(lines[0]), len(src_lines)))
    span = _span_for(spans, anchor - 1)
    if not span:
        return {"kind": "reentrancy_order", "detector": detector, "fn": None, "call": None, "guard": None,
                "writes": [], "state": "no_enclosing_function", "hint": "unsettled",
                "badge": RE_BADGE["no_enclosing_function"], "badge_zh": RE_BADGE_ZH["no_enclosing_function"],
                "evidence_lines": [], "summary": RE_SUMMARY["no_enclosing_function"],
                "summary_zh": RE_SUMMARY_ZH["no_enclosing_function"], "missing": None, "args": {}}
    body = _body(spans, span, src_lines)
    call = None
    for ln, text in body:
        m = EXT_CALL.search(text)
        if m:
            value = (m.group("v1") if m.groupdict().get("v1") else m.groupdict().get("v2")) or ""
            call = {"line": ln, "via": m.group("via"), "value": value.strip()[:80],
                    "text": text.strip()[:160]}
            break
    record = {
        "kind": "reentrancy_order",
        "detector": detector,
        "fn": span["name"],
        "call": call,
        "guard": None,
        "writes": [],
        "state": "no_external_call",
        "hint": "unsettled",
        "badge": RE_BADGE["no_external_call"],
        "badge_zh": RE_BADGE_ZH["no_external_call"],
        "evidence_lines": [],
        "summary": "",
        "missing": None,
    }
    guard = None
    if MUTEX.search(span["header"]):
        guard = {"line": span["head"] + 1, "text": strip_comments(src_lines[span["head"]]).strip()[:160],
                 "name": "nonReentrant"}
    else:
        for ln, text in body:
            m = MUTEX_BODY.search(text)
            if m:
                name = m.group("name") or m.group("name2")
                if not mutex_assigned(name, src_lines):
                    continue
                guard = {"line": ln, "text": text.strip()[:160], "name": name}
                break
    record["guard"] = guard
    by_name = {}
    for other in spans:
        by_name.setdefault(other["name"], other)
    helper = None
    for ln, text in body:
        for hm in re.finditer(r"(?<![\w.])(?P<fn>[A-Za-z_]\w*)\s*\(", text):
            fn_name = hm.group("fn")
            other = by_name.get(fn_name)
            if not other or other is span or fn_name in KEYWORDS:
                continue
            for hln, htext in _body(spans, other, src_lines):
                if EXT_CALL.search(htext):
                    helper = {"fn": fn_name, "line": hln, "text": htext.strip()[:160], "from": ln}
                    break
            if helper:
                break
        if helper:
            break
    if helper:
        record["call"] = {"line": helper["line"], "via": "helper:" + helper["fn"], "value": "",
                          "text": helper["text"], "from": helper["from"]}
        record["state"] = "call_in_helper"
        record["hint"] = "unsettled"
        record["badge"] = RE_BADGE["call_in_helper"]
        record["badge_zh"] = RE_BADGE_ZH["call_in_helper"]
        record["evidence_lines"] = [helper["from"], helper["line"]]
        record["summary"] = RE_SUMMARY["call_in_helper"].format(fn=helper["fn"], line=helper["line"],
                                                               call=helper["from"])
        record["missing"] = ("The state update and the external call sit in different functions; "
                             "open %s to judge the ordering." % helper["fn"])
        record["args"] = {"fn": helper["fn"], "line": helper["line"], "call": helper["from"], "name": "", "expr": ""}
        return record
    if not call:
        record["summary"] = RE_SUMMARY["no_external_call"]
        return record
    inside_calls = {ln for ln, text in body if EXT_CALL.search(text)}
    writes = [w for w in _writes(body, set()) if w["line"] not in inside_calls]
    record["writes"] = writes
    expr = call["value"] or ""
    sensitive = set()
    if expr:
        m = re.match(r"([A-Za-z_]\w*)", expr)
        if m:
            sensitive.add(m.group(1))
            for ln, text in body:
                if ln >= call["line"]:
                    break
                d = DECL_LOCAL.search(text)
                if d and d.group("name") == m.group(1):
                    for host in re.finditer(r"([A-Za-z_]\w*)\s*\[", text):
                        sensitive.add(host.group(1))
                    break
    before = [w for w in writes if w["line"] < call["line"]]
    after = [w for w in writes if w["line"] > call["line"]]
    dep_before = [w for w in before if w["name"] in sensitive]
    dep_after = [w for w in after if w["name"] in sensitive]
    if guard:
        state = "guarded_by_mutex"
        record["evidence_lines"] = [guard["line"], call["line"]]
        record["summary"] = RE_SUMMARY[state].format(line=guard["line"])
    elif dep_before:
        state = "effects_before_call"
        record["evidence_lines"] = [dep_before[0]["line"], call["line"]]
        record["summary"] = RE_SUMMARY[state].format(name=dep_before[0]["name"], line=dep_before[0]["line"],
                                                     call=call["line"])
    elif dep_after:
        state = "effects_after_call"
        record["evidence_lines"] = [call["line"], dep_after[0]["line"]]
        record["summary"] = RE_SUMMARY[state].format(name=dep_after[0]["name"], line=dep_after[0]["line"],
                                                     call=call["line"])
    elif after:
        state = "state_written_after_call"
        record["evidence_lines"] = [call["line"], after[0]["line"]]
        record["summary"] = RE_SUMMARY[state].format(line=after[0]["line"], call=call["line"])
    elif not writes:
        state = "no_state_change"
        record["evidence_lines"] = [call["line"]]
        record["summary"] = RE_SUMMARY[state].format(call=call["line"])
    else:
        state = "no_state_dependency"
        record["evidence_lines"] = [call["line"]]
        record["summary"] = RE_SUMMARY[state].format(call=call["line"], expr=expr or "a value")
    record["state"] = state
    record["args"] = {
        "line": (guard["line"] if guard else (dep_before[0]["line"] if dep_before else
                 (dep_after[0]["line"] if dep_after else (after[0]["line"] if after else call["line"])))),
        "call": call["line"],
        "name": (dep_before[0]["name"] if dep_before else (dep_after[0]["name"] if dep_after else "")),
        "expr": expr,
    }
    record["hint"] = RE_HINT[state]
    record["badge"] = RE_BADGE[state]
    record["badge_zh"] = RE_BADGE_ZH[state]
    if state == "no_state_change":
        record["missing"] = "Whether re-entry pays twice depends on state read by the callee or in another function."
    return record


# --- unchecked return values: is the call's result actually consumed? -----------------------

LOW_CALL = re.compile(
    r"\.\s*(?P<via>call|delegatecall|staticcall|callcode|send|transfer)\b"
    r"(?:\s*\.\s*value\s*\([^)]*\)|\s*\{\s*value\s*:\s*[^}]*\})?\s*\("
)
CHECKED_PREFIX = re.compile(r"(?:^|\s)(?:require|assert|if|while)\s*\(|\breturn\s")
CAPTURE = re.compile(r"(?:^|[\s(])(?P<name>[A-Za-z_]\w*)\s*=\s*$")
CHECK_USE = r"(?:raise|require|assert|if\s*\(\s*!?|return\s+!?)"


def return_check(detector, lines, fn_sig, src_lines):
    """Does the function consume the low-level call's return value?"""
    if not (detector or "").startswith("unchecked") or not src_lines:
        return None
    spans = _fn_spans(src_lines)
    anchor = max(1, min(int(lines[0]), len(src_lines)))
    span = _span_for(spans, anchor - 1)
    if not span:
        return None
    body = _body(spans, span, src_lines)
    found = None
    for ln, text in body:
        m = LOW_CALL.search(text)
        if m:
            found = (ln, text, m)
            break
    if not found:
        return None
    ln, text, m = found
    left = text[:m.start()]
    record = {
        "kind": "return_check",
        "detector": detector,
        "fn": span["name"],
        "call": {"line": ln, "via": m.group("via"), "text": text.strip()[:160]},
        "captured": None,
        "checked_at": None,
        "state": "ignored",
        "hint": "supports",
        "badge": "return value ignored",
        "badge_zh": "返回值被丢弃",
        "evidence_lines": [ln],
        "summary": "",
        "missing": None,
        "args": {"line": ln, "name": "", "check": ln},
    }
    if CHECKED_PREFIX.search(left):
        record["state"] = "checked_inline"
        record["checked_at"] = ln
        record["summary"] = ("The call's return value is consumed on the same line (line %d), so a failed "
                             "call is not silently ignored." % ln)
        record["hint"] = "contradicts"
        record["badge"] = "return value checked"
        record["badge_zh"] = "返回值已检查"
        return record
    cap = CAPTURE.search(left.rstrip())
    if cap:
        name = cap.group("name")
        record["captured"] = {"line": ln, "name": name}
        record["args"]["name"] = name
        use = re.compile(r"(!\s*%s\b|\b%s\s*(==|!=)\s*(false|true)|require\s*\([^)]*\b%s\b|if\s*\([^)]*\b%s\b)"
                         % (name, name, name, name))
        for l2, t2 in body:
            if l2 <= ln:
                continue
            if use.search(t2):
                record["state"] = "checked_after"
                record["checked_at"] = l2
                record["args"]["check"] = l2
                record["evidence_lines"] = [ln, l2]
                record["summary"] = ("The return value is stored on line %d and checked on line %d, so a "
                                     "failed call is handled." % (ln, l2))
                record["hint"] = "contradicts"
                record["badge"] = "return value checked"
                record["badge_zh"] = "返回值已检查"
                return record
        record["state"] = "captured_unused"
        record["summary"] = ("The return value is stored in %s on line %d but never checked in this "
                             "function, so a failed call is silently ignored." % (name, ln))
        return record
    record["summary"] = ("The call on line %d discards its return value, so a failed call is silently "
                         "ignored." % ln)
    return record


RC_SUMMARY_ZH = {
    "checked_inline": "同一行（第 {line} 行）就使用了返回值，失败调用不会被静默忽略。",
    "checked_after": "返回值在第 {line} 行保存、第 {check} 行检查，失败调用会被处理。",
    "captured_unused": "返回值在第 {line} 行存入 {name}，但本函数内没有任何检查，失败调用会被静默忽略。",
    "ignored": "第 {line} 行的调用丢弃了返回值，失败调用会被静默忽略。",
}



# --- timestamp dependence: is the clock used as a source of value, or only as a deadline? -----

TS_CMP = re.compile(r"block\.timestamp\s*(?P<op><=|>=|<|>|==|!=)|(?P<op2><=|>=|<|>|==|!=)\s*block\.timestamp")
TS_ASSIGN = re.compile(r"^\s*(?P<name>[A-Za-z_]\w*)\s*=\s*block\.timestamp\s*;")
TS_VALUE_USE = re.compile(r"(==|!=|%|keccak256|abi\.encode)")
LOOP_RE = re.compile(r"\b(?:for|while)\s*\(")
CONST_BOUND = re.compile(r"\bfor\s*\([^;]*;[^;]*[<>]=?\s*\d+\s*;")

TS_BADGE = {
    "deadline_compare": "timestamp used as a deadline",
    "value_source": "timestamp feeds a value",
    "unsettled": "timestamp use unresolved",
}
TS_BADGE_ZH = {
    "deadline_compare": "时间戳只用于期限比较",
    "value_source": "时间戳参与取值",
    "unsettled": "时间戳用法未定",
}
TS_SUMMARY = {
    "deadline_compare": "Line %(line)d compares block.timestamp against a stored or parameterised bound. "
                        "That is a deadline or staleness window, and every node orders block timestamps the same "
                        "way, so an attacker gains nothing by nudging the clock.",
    "value_source": "block.timestamp feeds a value that is later compared for equality or hashed "
                     "(line %(line)d), so the exact second matters and a miner can steer it.",
    "unsettled": "block.timestamp is used on line %(line)d in a way this check cannot classify.",
}
TS_SUMMARY_ZH = {
    "deadline_compare": "第 {line} 行把 block.timestamp 与一个存储值或参数比较，这是期限/陈旧性判断；"
                        "各节点对区块时间的排序一致，攻击者拨动时间戳拿不到好处。",
    "value_source": "block.timestamp 参与了后续的相等比较或哈希（第 {line} 行），具体秒数会影响结果，矿工可以左右它。",
    "unsettled": "第 {line} 行的时间戳用法无法归类。",
}

LC_BADGE = {
    "no_loop": "no loop at the flagged line",
    "constant_bound": "loop bound is a constant",
    "attacker_length": "loop bound comes from input",
}
LC_BADGE_ZH = {
    "no_loop": "该行不在循环里",
    "constant_bound": "循环次数是常量",
    "attacker_length": "循环次数来自输入",
}
LC_SUMMARY = {
    "no_loop": "The flagged line (or its function) contains no loop, so there is no multi-call pattern to "
                "grief: the detector matched an external call that is not in a loop.",
    "constant_bound": "The loop on line %(line)d is bounded by a literal constant, so the caller cannot "
                       "stretch it and exhaust the gas it is given.",
    "attacker_length": "The loop bound on line %(line)d comes from a caller-supplied length, so the number of "
                        "calls is under the caller's control.",
}
LC_SUMMARY_ZH = {
    "no_loop": "被标记的行（及其所在函数）里没有循环，不存在多重调用的耗气模式；检测器匹配到的外部调用不在循环内。",
    "constant_bound": "第 {line} 行的循环以字面常量作为上界，调用者无法拉长循环耗尽给定 gas。",
    "attacker_length": "第 {line} 行的循环上界来自调用者提供的长度，调用次数由调用者控制。",
}


def timestamp_use(detector, lines, fn_sig, src_lines):
    """Time dependence: a deadline comparison is safe, a value derived from the clock is not."""
    if "timestamp" not in (detector or "") or not src_lines:
        return None
    spans = _fn_spans(src_lines)
    anchor = max(1, min(int(lines[0]), len(src_lines)))
    span = _span_for(spans, anchor - 1)
    body = _body(spans, span, src_lines) if span else [(anchor, strip_comments(src_lines[anchor - 1]))]
    record = {"kind": "timestamp_use", "detector": detector, "fn": span["name"] if span else None,
              "state": "unsettled", "hint": "unsettled", "badge": TS_BADGE["unsettled"],
              "badge_zh": TS_BADGE_ZH["unsettled"], "summary": "", "missing": None,
              "evidence_lines": [anchor], "a": "", "args": {"line": anchor, "name": ""}}
    assigns = {}
    for ln, text in body:
        m = TS_ASSIGN.search(text)
        if m:
            assigns[m.group("name")] = ln
    for ln, text in body:
        if "block.timestamp" not in text:
            continue
        m = TS_CMP.search(text)
        if m and not assigns:
            record.update(state="deadline_compare", hint="contradicts",
                          badge=TS_BADGE["deadline_compare"], badge_zh=TS_BADGE_ZH["deadline_compare"],
                          evidence_lines=[ln], args={"line": ln, "name": ""})
            record["summary"] = TS_SUMMARY["deadline_compare"] % {"line": ln}
            return record
        if m and assigns:
            continue
    for name, ln in assigns.items():
        use = re.compile(r"\b%s\b[^;]*(==|!=)|(==|!=)[^;]*\b%s\b|keccak256[^;]*\b%s\b|%%[^;]*\b%s\b"
                         % (name, name, name, name))
        for ln2, text2 in body:
            if ln2 == ln or not use.search(text2):
                continue
            record.update(state="value_source", hint="supports",
                          badge=TS_BADGE["value_source"], badge_zh=TS_BADGE_ZH["value_source"],
                          evidence_lines=[ln, ln2], args={"line": ln, "name": name})
            record["summary"] = TS_SUMMARY["value_source"] % {"line": ln}
            return record
    m = TS_CMP.search(strip_comments(src_lines[anchor - 1]))
    if m:
        record.update(state="deadline_compare", hint="contradicts",
                      badge=TS_BADGE["deadline_compare"], badge_zh=TS_BADGE_ZH["deadline_compare"],
                      args={"line": anchor, "name": ""})
        record["summary"] = TS_SUMMARY["deadline_compare"] % {"line": anchor}
        return record
    record["summary"] = TS_SUMMARY["unsettled"] % {"line": anchor}
    return record


def loop_call(detector, lines, fn_sig, src_lines):
    """Gas griefing only exists when the caller controls how many calls the loop makes."""
    if (detector or "") != "calls-loop" or not src_lines:
        return None
    spans = _fn_spans(src_lines)
    anchor = max(1, min(int(lines[0]), len(src_lines)))
    span = _span_for(spans, anchor - 1)
    body = _body(spans, span, src_lines) if span else [(anchor, strip_comments(src_lines[anchor - 1]))]
    record = {"kind": "loop_call", "detector": detector, "fn": span["name"] if span else None,
              "state": "attacker_length", "hint": "unsettled", "badge": LC_BADGE["attacker_length"],
              "badge_zh": LC_BADGE_ZH["attacker_length"], "summary": "", "missing": None,
              "evidence_lines": [anchor], "args": {"line": anchor}}
    heads = [(ln, text) for ln, text in body if LOOP_RE.search(text)]
    if not heads:
        record.update(state="no_loop", hint="contradicts", badge=LC_BADGE["no_loop"],
                      badge_zh=LC_BADGE_ZH["no_loop"], evidence_lines=[anchor])
        record["summary"] = LC_SUMMARY["no_loop"]
        return record
    for ln, text in heads:
        if CONST_BOUND.search(text):
            record.update(state="constant_bound", hint="contradicts", badge=LC_BADGE["constant_bound"],
                          badge_zh=LC_BADGE_ZH["constant_bound"], evidence_lines=[ln],
                          args={"line": ln})
            record["summary"] = LC_SUMMARY["constant_bound"] % {"line": ln}
            return record
    record["summary"] = LC_SUMMARY["attacker_length"] % {"line": heads[0][0]}
    return record


# --- origin check: is the authorisation subject the account or the contract? ----------------
ORIGIN = re.compile(r"tx\.origin\s*(?P<op>==|!=)\s*(?P<target>[A-Za-z_][\w\.\[\]]*|0x[0-9a-fA-F]+)")
ORIGIN_REV = re.compile(r"(?P<target>[A-Za-z_][\w\.\[\]]*|0x[0-9a-fA-F]+)\s*(?P<op>==|!=)\s*tx\.origin")
ORIGIN_GATE = re.compile(r"\b(require|assert|if|revert)\b")
ORIGIN_MOD = re.compile(r"^\s*modifier\s+(?P<name>[A-Za-z_]\w*)")

OC_BADGE = {
    "origin_selfcheck": "origin vs msg.sender",
    "origin_owner_guard": "authorised by origin",
    "origin_unused": "comparison only",
}
OC_BADGE_ZH = {
    "origin_selfcheck": "与 msg.sender 比较",
    "origin_owner_guard": "按发起点授权",
    "origin_unused": "只是比较",
}
OC_SUMMARY = {
    "origin_selfcheck": "Line {line} compares tx.origin with msg.sender. That is the recommended way to reject contract callers, so the flagged construct is the mitigation rather than the flaw.",
    "origin_owner_guard": "Line {line} authorises on tx.origin against {target}, an address the contract stores. A contract that calls on the owner's behalf still presents the owner's origin, so the privileged branch runs without the owner's intent.",
    "origin_unused": "tx.origin is compared on line {line}, but the comparison does not gate anything here; nothing in this function is authorised by the origin value.",
}
OC_SUMMARY_ZH = {
    "origin_selfcheck": "第 {line} 行把 tx.origin 与 msg.sender 比较，这是拒绝合约调用者的推荐写法，工具报的构造在这里是缓解措施而不是缺陷。",
    "origin_owner_guard": "第 {line} 行用 tx.origin 与 {target} 比较来授权，后者是合约里保存的地址。替所有者发起调用的合约仍然带着所有者的 origin，因此特权分支能在所有者未参与的情况下执行。",
    "origin_unused": "第 {line} 行比较了 tx.origin，但这一行没有用它做门禁；本函数没有任何分支按发起点授权。",
}


def _modifier_span(lines, idx):
    """Span of the modifier whose body contains idx (function spans do not cover modifiers)."""
    for i in range(idx, max(-1, idx - 60), -1):
        m = ORIGIN_MOD.match(strip_comments(lines[i]))
        if not m:
            continue
        depth = 0
        end = i
        for k in range(i, len(lines)):
            text = strip_comments(lines[k])
            depth += text.count("{") - text.count("}")
            end = k
            if "{" in text and depth <= 0:
                break
        return {"name": m.group("name"), "head": i, "body_start": i, "body_end": end,
                "header": strip_comments(lines[i]), "vis": "modifier", "guarded": True}
    return None


def origin_check(detector, lines, fn_sig, src_lines):
    """tx.origin is only a flaw when the origin value is what authorises the action."""
    if (detector or "") != "tx-origin" or not src_lines:
        return None
    anchor = max(1, min(int(lines[0]), len(src_lines)))
    hit = None
    for idx in range(anchor - 1, len(src_lines)):
        text = strip_comments(src_lines[idx])
        m = ORIGIN.search(text) or ORIGIN_REV.search(text)
        if m:
            hit = (idx + 1, text, m)
            break
    if not hit:
        for idx in range(anchor - 2, -1, -1):
            text = strip_comments(src_lines[idx])
            m = ORIGIN.search(text) or ORIGIN_REV.search(text)
            if m:
                hit = (idx + 1, text, m)
                break
    if not hit:
        return None
    ln, text, m = hit
    target = m.group("target").strip()
    op = m.group("op")
    spans = _fn_spans(src_lines)
    span = _enclosing(spans, ln - 1) or _modifier_span(src_lines, ln - 1)
    record = {"kind": "origin_check", "detector": detector, "fn": span["name"] if span else None,
              "check": {"line": ln, "op": op, "target": target, "text": text.strip()[:160]},
              "state": "origin_unused", "hint": "unsettled",
              "badge": OC_BADGE["origin_unused"], "badge_zh": OC_BADGE_ZH["origin_unused"],
              "evidence_lines": [ln], "summary": "", "missing": None,
              "args": {"line": ln, "target": target}}
    if span and span.get("vis") == "modifier":
        record["via"] = span["name"]
    gated = bool(ORIGIN_GATE.search(text))
    if target == "msg.sender":
        record.update(state="origin_selfcheck", hint="contradicts",
                      badge=OC_BADGE["origin_selfcheck"], badge_zh=OC_BADGE_ZH["origin_selfcheck"])
        record["summary"] = OC_SUMMARY["origin_selfcheck"].format(line=ln)
        return record
    if gated:
        record.update(state="origin_owner_guard", hint="supports",
                      badge=OC_BADGE["origin_owner_guard"], badge_zh=OC_BADGE_ZH["origin_owner_guard"])
        record["summary"] = OC_SUMMARY["origin_owner_guard"].format(line=ln, target=target)
        return record
    record["summary"] = OC_SUMMARY["origin_unused"].format(line=ln)
    return record


# --- token return flow: is the transfer's success verified some other way? ------------------

TOKEN_CALL = re.compile(r"\b(?P<obj>[A-Za-z_]\w*)\s*\.\s*(?P<via>transferFrom|transfer)\s*\(")
BALANCE_CHECK = re.compile(r"\bbalanceOf\s*\(")
CHECKED_CALL = re.compile(r"(require|assert|if|revert|bool|return)\b[^;]*\.\s*(transferFrom|transfer)\s*\(")
SAFE_TOKEN = re.compile(r"\b(safeTransfer|safeTransferFrom|SafeERC20)\b")

TR_BADGE = {
    "token_reverts": "token reverts on failure, so the dropped bool cannot be false",
    "token_false": "token can return false, so a failed transfer would pass silently",
    "token_unresolved": "token implementation not resolved from the import graph",
    "balance_checked": "success verified by a balance check",
    "return_checked": "return value checked",
    "unchecked": "return value ignored",
    "unsettled": "token call not classified",
}
TR_BADGE_ZH = {
    "token_reverts": "代币失败即 revert，被丢弃的返回值不可能是 false",
    "token_false": "代币可能返回 false，失败会被静默吞掉",
    "token_unresolved": "代币实现没能从 import 图里解析出来",
    "balance_checked": "用余额变化校验了成功",
    "return_checked": "返回值已检查",
    "unchecked": "返回值被丢弃",
    "unsettled": "代币调用未归类",
}
TR_SUMMARY = {
    "token_reverts": "The transfer on line %(line)d discards its bool, but the declared token type resolves to "
                      "%(impl_contract)s.%(impl_fn)s in %(impl_file)s (line %(impl_line)d), which can only "
                      "succeed or revert: a failed transfer cannot come back as false, so nothing is lost.",
    "token_false": "The transfer on line %(line)d discards its bool, and %(impl_contract)s.%(impl_fn)s in "
                   "%(impl_file)s (line %(impl_line)d) has a path that returns false, so a failed transfer "
                   "would pass silently.",
    "token_unresolved": "The transfer on line %(line)d discards its bool; what the declared type does on failure "
                        "could not be read from the import graph, so the alert stays open.",
    "balance_checked": "The transfer on line %(line)d discards its bool, but the function verifies the outcome "
                       "with a balanceOf check (line %(check)d), so a silent failure cannot go unnoticed.",
    "return_checked": "The transfer on line %(line)d has its return value tested (line %(check)d), so a failed "
                       "transfer is handled.",
    "unchecked": "The transfer on line %(line)d discards its return value and nothing in this function reads "
                 "balanceOf afterwards, so whether a failure passes silently depends on the token implementation "
                 "(a token that reverts on failure cannot, one that returns false can).",
    "unsettled": "The token call on line %(line)d could not be classified.",
}
TR_SUMMARY_ZH = {
    "token_reverts": "第 {line} 行的转账丢弃了返回值，但声明的代币类型解析到 {impl_file} 第 {impl_line} 行的 {impl_contract}.{impl_fn}：该实现只会成功或 revert，失败不可能以 false 返回，所以没有信息被丢。",
    "token_false": "第 {line} 行的转账丢弃了返回值，而 {impl_file} 第 {impl_line} 行的 {impl_contract}.{impl_fn} 存在返回 false 的路径，失败会被静默吞掉。",
    "token_unresolved": "第 {line} 行的转账丢弃了返回值；声明的代币类型在 import 图里读不到失败路径，告警保持开放。",
    "balance_checked": "第 {line} 行的转账丢弃了返回值，但本函数在第 {check} 行用 balanceOf 校验了结果，静默失败不会被放过。",
    "return_checked": "第 {line} 行的转账在第 {check} 行检查了返回值，失败会被处理。",
    "unchecked": "第 {line} 行的转账丢弃了返回值，本函数之后也没有读取 balanceOf；失败会不会被吞掉取决于代币实现（revert 的不会，返回 false 的会）。",
    "unsettled": "第 {line} 行的代币调用无法归类。",
}


def _rel_impl(path):
    text = str(path).replace(chr(92), "/")
    marker = "data/raw/"
    idx = text.find(marker)
    if idx >= 0:
        return text[idx + len(marker):]
    parts = text.split("/")
    return "/".join(parts[-2:])


def _token_impl(graph, type_name):
    """(state, where) for a declared token type: can a failed transfer come back as false?"""
    found = graph.function(type_name, ["transfer", "transferFrom"])
    if not found:
        return "unresolved", None
    body = found["body"]
    text = body
    for inner in ("_transfer", "_update"):
        deep = graph.function(found["contract"], [inner])
        if deep:
            text += chr(10) + deep["body"]
    if re.search(r"\breturn\s+false\b", text):
        return "returns_false", found
    if re.search(r"\breturn\s+(?!true\b)[A-Za-z_]\w*\s*;", body):
        return "returns_false", found
    if re.search(r"\b(require|assert|revert)\b", text) or re.search(r"\breturn\s+true\s*;", body):
        return "reverts", found
    return "unresolved", found


def token_return_flow(detector, lines, fn_sig, src_lines, path=None, project_root=None):
    """unchecked-transfer: an ERC20 call whose bool is dropped is harmless when a balance check follows."""
    if (detector or "") != "unchecked-transfer" or not src_lines:
        return None
    spans = _fn_spans(src_lines)
    anchor = max(1, min(int(lines[0]), len(src_lines)))
    span = _span_for(spans, anchor - 1)
    body = _body(spans, span, src_lines) if span else [(anchor, strip_comments(src_lines[anchor - 1]))]
    found = None
    for ln, text in body:
        m = TOKEN_CALL.search(text)
        if m:
            found = (ln, text, m)
            break
    if not found:
        return None
    ln, text, m = found
    record = {"kind": "token_return_flow", "detector": detector, "fn": span["name"] if span else None,
              "call": {"line": ln, "via": m.group("via"), "obj": m.group("obj"), "text": text.strip()[:160]},
              "state": "unchecked", "hint": "supports", "badge": TR_BADGE["unchecked"],
              "badge_zh": TR_BADGE_ZH["unchecked"], "evidence_lines": [ln], "summary": "",
              "missing": None, "args": {"line": ln, "check": ln}}
    for ln2, t2 in body:
        cm = CHECKED_CALL.search(t2)
        if cm and (ln2 == ln or ln2 > ln):
            record.update(state="return_checked", hint="contradicts", badge=TR_BADGE["return_checked"],
                          badge_zh=TR_BADGE_ZH["return_checked"], evidence_lines=[ln, ln2],
                          args={"line": ln, "check": ln2})
            record["summary"] = TR_SUMMARY["return_checked"] % {"line": ln, "check": ln2}
            return record
    for ln2, t2 in body:
        if ln2 > ln and BALANCE_CHECK.search(t2):
            record.update(state="balance_checked", hint="contradicts", badge=TR_BADGE["balance_checked"],
                          badge_zh=TR_BADGE_ZH["balance_checked"], evidence_lines=[ln, ln2],
                          args={"line": ln, "check": ln2})
            record["summary"] = TR_SUMMARY["balance_checked"] % {"line": ln, "check": ln2}
            return record
    if SAFE_TOKEN.search(chr(10).join(t for _, t in body)):
        record.update(state="return_checked", hint="contradicts", badge=TR_BADGE["return_checked"],
                      badge_zh=TR_BADGE_ZH["return_checked"])
        record["summary"] = TR_SUMMARY["return_checked"] % {"line": ln, "check": ln}
        return record
    record["hint"] = "unsettled"
    record["args"] = {"line": ln, "check": ln, "impl_file": "", "impl_line": 0,
                      "impl_contract": "", "impl_fn": ""}
    record["summary"] = TR_SUMMARY["unchecked"] % {"line": ln, "check": ln}
    if not path:
        return record
    try:
        graph = source_index.graph_for(path, project_root)
    except Exception:
        return record
    decl = graph.declaration(record["call"]["obj"])
    type_name = decl[0] if decl else None
    state, found = _token_impl(graph, type_name) if type_name else ("unresolved", None)
    impl = {"type": type_name, "state": state}
    if found:
        impl.update({"file": _rel_impl(found["path"]), "line": found["line"],
                     "contract": found["contract"], "fn": found["name"]})
    record["impl"] = impl
    if state == "reverts":
        record.update(state="token_reverts", hint="contradicts", badge=TR_BADGE["token_reverts"],
                      badge_zh=TR_BADGE_ZH["token_reverts"])
    elif state == "returns_false":
        record.update(state="token_false", hint="supports", badge=TR_BADGE["token_false"],
                      badge_zh=TR_BADGE_ZH["token_false"])
    else:
        record.update(state="token_unresolved", hint="unsettled", badge=TR_BADGE["token_unresolved"],
                      badge_zh=TR_BADGE_ZH["token_unresolved"])
    record["args"] = {"line": ln, "check": ln,
                      "impl_file": impl.get("file") or "", "impl_line": impl.get("line") or 0,
                      "impl_contract": impl.get("contract") or type_name or "?",
                      "impl_fn": impl.get("fn") or "transfer"}
    record["summary"] = TR_SUMMARY[record["state"]] % record["args"]
    return record


# --- division precision: is the truncated quotient a scale, or runtime data? ----------------

DIV_OP = re.compile(r"(?P<num>[^;{}()\n]*?)\s*/\s*(?P<den>[A-Za-z_]\w*|\d[\d_]*(?:\.\d+)?)")
CONST_DECL = re.compile(r"\bconstant\b[^;=]*=\s*[\d_]+")
NAMED_CONST = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
MULDIV_CALL = re.compile(r"\b(mulDiv|fullMulDiv|FullMath|Math\.mulDiv)\w*\b")
CEIL_ROUND = re.compile(r"\+\s*[^;]*?-\s*1\s*\)\s*/|\+\s*1\s*\)\s*/\s*")
BITS_SHIFT = re.compile(r">>\s*\d+|<<\s*\d+")

DP_BADGE = {
    "constant_scale": "constant divisor (a scale, not data)",
    "rounding_by_design": "explicit rounding helper",
    "runtime_division": "runtime divisor truncated before use",
    "yul_division": "Yul div() inside assembly (explicit integer division)",
    "unsettled": "division not classified",
}
DP_BADGE_ZH = {
    "constant_scale": "除数是常量（缩放，不是数据）",
    "rounding_by_design": "显式的取整/乘除辅助",
    "runtime_division": "运行时除数被截断后再使用",
    "yul_division": "assembly 里的 Yul div()（显式整数除法）",
    "unsettled": "除法未归类",
}
DP_SUMMARY = {
    "constant_scale": "The division on line %(line)d divides by the constant %(den)s, which is a scale factor "
                      "(unit conversion or padding), not runtime data; truncation there is the intended rounding.",
    "rounding_by_design": "The expression on line %(line)d rounds explicitly (ceiling adjustment or a mulDiv helper), "
                           "so the quotient is not multiplied by a value that would amplify the truncation.",
    "runtime_division": "The quotient on line %(line)d is produced from the runtime divisor %(den)s and then used in "
                        "arithmetic, so the truncation can be amplified.",
    "yul_division": "The division on line %(line)d is the Yul opcode div() inside an assembly block: explicit "
                      "256-bit integer division whose rounding is written out in the surrounding bit operations, "
                      "not a decimal multiply that loses precision.",
    "unsettled": "The division on line %(line)d could not be classified.",
}
DP_SUMMARY_ZH = {
    "constant_scale": "第 {line} 行除的是常量 {den}，这是缩放因子（单位换算或补齐），不是运行时数据；此处的截断就是预期的取整。",
    "rounding_by_design": "第 {line} 行的表达式显式处理了取整（向上取整或 mulDiv 辅助），商不会被放大截断误差。",
    "runtime_division": "第 {line} 行的商来自运行时除数 {den} 并继续参与算术，截断误差会被放大。",
    "yul_division": "第 {line} 行是 assembly 里的 Yul div()：对 256 位整数做显式整数除法，取整方式写在周围的位运算里，不是先除后乘丢精度。",
    "unsettled": "第 {line} 行的除法无法归类。",
}



YUL_DIV = re.compile(r"\bdiv\s*\(")


def _in_assembly(span, src_lines, ln):
    """True when line ln sits inside an `assembly {` block of the enclosing function."""
    if not span:
        return False
    depth = 0
    asm = []
    for i in range(span["head"] + 1, min(ln, len(src_lines)) + 1):
        text = strip_comments(src_lines[i - 1])
        if re.search(r"\bassembly\b", text):
            asm.append(depth + text.count("{"))
        depth += text.count("{") - text.count("}")
        while asm and depth < asm[-1]:
            asm.pop()
    return bool(asm)


def _yul_division(record, span, src_lines, anchor):
    """Slither reports Yul div() as divide-before-multiply; inside assembly the rounding is explicit."""
    hi = min((span or {}).get("body_end", anchor), anchor + 6)
    for ln in range(anchor, hi + 1):
        text = strip_comments(src_lines[ln - 1])
        if YUL_DIV.search(text) and _in_assembly(span, src_lines, ln):
            record.update(state="yul_division", hint="contradicts", badge=DP_BADGE["yul_division"],
                          badge_zh=DP_BADGE_ZH["yul_division"], evidence_lines=[ln],
                          args={"line": ln, "den": "", "name": ""})
            record["call"] = {"line": ln, "den": "", "text": text.strip()[:160]}
            record["summary"] = DP_SUMMARY["yul_division"] % {"line": ln, "den": ""}
            return record
    return None

def division_precision(detector, lines, fn_sig, src_lines):
    """divide-before-multiply: dividing by a scale is intended rounding, dividing by data is not."""
    if (detector or "") != "divide-before-multiply" or not src_lines:
        return None
    spans = _fn_spans(src_lines)
    anchor = max(1, min(int(lines[0]), len(src_lines)))
    span = _span_for(spans, anchor - 1)
    body = _body(spans, span, src_lines) if span else [(anchor, strip_comments(src_lines[anchor - 1]))]
    constants = set()
    for _, text in enumerate(src_lines, 1):
        m = CONST_DECL.search(text)
        if m:
            name = re.findall(r"[A-Za-z_]\w*", text.split("=")[0])
            if name:
                constants.add(name[-1])
    target = None
    for delta in range(0, 7):
        for ln in (anchor - delta, anchor + delta):
            if ln < 1 or ln > len(src_lines):
                continue
            text = strip_comments(src_lines[ln - 1])
            m = DIV_OP.search(text)
            if m:
                target = (ln, text, m)
                break
        if target:
            break
    if not target:
        stub = {"kind": "division_precision", "detector": detector, "fn": span["name"] if span else None,
                "call": {}, "state": "unsettled", "hint": "unsettled", "badge": DP_BADGE["unsettled"],
                "badge_zh": DP_BADGE_ZH["unsettled"], "evidence_lines": [anchor], "summary": "",
                "missing": None, "args": {}}
        return _yul_division(stub, span, src_lines, anchor)
    ln, text, m = target
    den = m.group("den")
    record = {"kind": "division_precision", "detector": detector, "fn": span["name"] if span else None,
              "call": {"line": ln, "den": den, "text": text.strip()[:160]},
              "state": "unsettled", "hint": "unsettled", "badge": DP_BADGE["unsettled"],
              "badge_zh": DP_BADGE_ZH["unsettled"], "evidence_lines": [ln], "summary": "",
              "missing": None, "args": {"line": ln, "den": den, "name": den}}
    numeric = bool(re.match(r"^\d", den))
    if numeric or den in constants or NAMED_CONST.match(den):
        record.update(state="constant_scale", hint="contradicts", badge=DP_BADGE["constant_scale"],
                      badge_zh=DP_BADGE_ZH["constant_scale"])
        record["summary"] = DP_SUMMARY["constant_scale"] % {"line": ln, "den": den}
        return record
    body_text = chr(10).join(t for _, t in body)
    if MULDIV_CALL.search(body_text) or CEIL_ROUND.search(text) or BITS_SHIFT.search(text):
        record.update(state="rounding_by_design", hint="contradicts", badge=DP_BADGE["rounding_by_design"],
                      badge_zh=DP_BADGE_ZH["rounding_by_design"])
        record["summary"] = DP_SUMMARY["rounding_by_design"] % {"line": ln, "den": den}
        return record
    if re.search(r"\*", text[m.end():]) or re.search(r"\*", text[:m.start()]):
        record.update(state="runtime_division", hint="supports", badge=DP_BADGE["runtime_division"],
                      badge_zh=DP_BADGE_ZH["runtime_division"])
        record["summary"] = DP_SUMMARY["runtime_division"] % {"line": ln, "den": den}
        return record
    record["summary"] = DP_SUMMARY["unsettled"] % {"line": ln, "den": den}
    return record

ARITH_DETECTORS = {"unguarded-arithmetic", "unchecked-block-arithmetic", "possible-div-by-zero", "narrowing-cast"}
PRAGMA_SOL_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
AS_SAFEMATH = re.compile(r"\.\s*(add|sub|mul|div|mod|tryAdd|trySub|tryMul|tryDiv)\s*\(")
AS_GUARD_BOUND = re.compile(r"\b(?:require|assert|if)\s*\([^)]*(?:>=|>|<|<=)")
AS_TAUTOLOGY = re.compile(r"\b(?:require|assert)\s*\([^;]*-\s*[^;>]+>=\s*0\s*[,)]")
AS_DIV_OP = re.compile(r"(?<![/*])/(?![/*=])\s*([A-Za-z_]\w*)|%\s*([A-Za-z_]\w*)")
AS_NARROW_CAST = re.compile(r"\b(uint8|uint16|uint24|uint32|uint48|uint56|uint64|uint96|int8|int16|int32|int64)\s*\(\s*([A-Za-z_]\w*)\s*\)")

AS_BADGE = {
    "safe_checked_08": "checked by Solidity 0.8+ compiler",
    "safe_safemath": "checked via SafeMath",
    "guarded_precondition": "bounded by enclosing guard",
    "unchecked_block_arith": "unchecked { } disables overflow checks",
    "pre08_raw_arith": "pre-0.8 raw arithmetic (wraps silently)",
    "possible_div_by_zero": "runtime divisor lacks zero-check",
    "unsafe_narrowing_cast": "narrowing cast lacks range bound",
    "unsettled": "arithmetic safety not settled",
}
AS_BADGE_ZH = {
    "safe_checked_08": "Solidity 0.8+ 编译器默认溢出检查",
    "safe_safemath": "使用 SafeMath 检查溢出",
    "guarded_precondition": "函数内前置条件已做边界/非零校验",
    "unchecked_block_arith": "位于 unchecked { } 块内（关闭了 0.8+ 检查）",
    "pre08_raw_arith": "0.8 之前原生算术（无 SafeMath，溢出会静默回绕）",
    "possible_div_by_zero": "运行时除数在函数内无非零检查",
    "unsafe_narrowing_cast": "窄整型强转在函数内缺少范围校验",
    "unsettled": "算术安全性未能确定",
}
AS_SUMMARY = {
    "safe_checked_08": "Line %(line)d compiles under Solidity %(pragma)s outside unchecked { }, so overflow/underflow reverts automatically.",
    "safe_safemath": "Line %(line)d calls SafeMath on the arithmetic operation, so overflow/underflow reverts.",
    "guarded_precondition": "A prior check in the enclosing function (L%(guard)d) bounds %(den)s before line %(line)d.",
    "unchecked_block_arith": "Line %(line)d sits inside an unchecked { } block under %(pragma)s, which disables built-in overflow/underflow checks.",
    "pre08_raw_arith": "Line %(line)d performs unchecked native arithmetic under pre-0.8 Solidity (%(pragma)s) without SafeMath or a range guard.",
    "possible_div_by_zero": "Line %(line)d divides/modulos by runtime identifier %(den)s with no non-zero check found in the enclosing function.",
    "unsafe_narrowing_cast": "Line %(line)d narrows %(den)s into a smaller integer type without a prior range bound or SafeCast.",
    "unsettled": "Arithmetic safety on line %(line)d could not be settled from this file alone.",
}
AS_SUMMARY_ZH = {
    "safe_checked_08": "第 {line} 行编译版本为 Solidity {pragma} 且不在 unchecked {{ }} 块内，溢出会自动 revert。",
    "safe_safemath": "第 {line} 行通过 SafeMath 执行运算，溢出会自动 revert。",
    "guarded_precondition": "所属函数前置校验（第 {guard} 行）已对 {den} 做范围/非零限制，早于第 {line} 行执行。",
    "unchecked_block_arith": "第 {line} 行在 {pragma} 的 unchecked {{ }} 块内执行，已显式关闭 0.8+ 溢出/下溢检查。",
    "pre08_raw_arith": "第 {line} 行在 0.8 之前版本（{pragma}）做原生算术且未见 SafeMath 或边界校验，溢出会静默回绕。",
    "possible_div_by_zero": "第 {line} 行以运行时变量 {den} 为除数/模数，且函数内前置行未见非零检查。",
    "unsafe_narrowing_cast": "第 {line} 行将 {den} 截断为更窄的整数类型，函数内未见先验边界检查或 SafeCast。",
    "unsettled": "仅凭当前文件无法确定第 {line} 行算术的边界安全性。",
}


def _in_unchecked(span, src_lines, ln):
    """True when line ln sits inside (or on a single-line) `unchecked { ... }` block."""
    if not span:
        return False
    cur = strip_comments(src_lines[ln - 1])
    if re.search(r"\bunchecked\s*\{", cur):
        return True
    depth = 0
    stk = []
    for i in range(span["head"] + 1, min(ln, len(src_lines)) + 1):
        text = strip_comments(src_lines[i - 1])
        if re.search(r"\bunchecked\s*\{", text):
            stk.append(depth + text.count("{"))
        depth += text.count("{") - text.count("}")
        if i == ln and stk:
            return True
        while stk and depth < stk[-1]:
            stk.pop()
    return bool(stk)


def arithmetic_safety(detector, lines, fn_sig, src_lines):
    """9th deterministic evidence card: settle pragma, unchecked blocks, SafeMath, preconditions, and div-by-zero."""
    if (detector or "") not in ARITH_DETECTORS or not src_lines:
        return None
    anchor = max(1, min(int(lines[0]), len(src_lines)))
    src_text = "\n".join(src_lines)
    pm = PRAGMA_SOL_RE.search(src_text)
    pragma = pm.group(1).strip() if pm else "unknown"
    pre08 = any(v in pragma for v in ("0.4.", "0.5.", "0.6.", "0.7.")) or pragma == "unknown"

    spans = _fn_spans(src_lines)
    span = _span_for(spans, anchor - 1)
    body = _body(spans, span, src_lines) if span else [(anchor, strip_comments(src_lines[anchor - 1]))]
    line_txt = strip_comments(src_lines[anchor - 1]).strip()

    record = {
        "kind": "arithmetic_safety",
        "detector": detector,
        "fn": span["name"] if span else None,
        "call": {"line": anchor, "text": line_txt[:160]},
        "state": "unsettled",
        "hint": "unsettled",
        "badge": AS_BADGE["unsettled"],
        "badge_zh": AS_BADGE_ZH["unsettled"],
        "evidence_lines": [anchor],
        "summary": "",
        "missing": None,
        "args": {"line": anchor, "pragma": pragma, "guard": anchor, "den": "operand"},
    }

    if detector == "possible-div-by-zero":
        dm = AS_DIV_OP.search(line_txt)
        den = (dm.group(1) or dm.group(2)) if dm else "divisor"
        pat_nz = re.compile(r"\b%s\b\s*(?:!=|>)\s*0|\b0\s*(?:<|!=)\s*\b%s\b|\bif\s*\([^)]*\b%s\b\s*==\s*0"
                            % (re.escape(den), re.escape(den), re.escape(den)))
        for ln, txt in body:
            if ln > anchor:
                break
            if pat_nz.search(txt):
                record.update(state="guarded_precondition", hint="contradicts",
                              badge=AS_BADGE["guarded_precondition"], badge_zh=AS_BADGE_ZH["guarded_precondition"],
                              evidence_lines=[ln, anchor],
                              args={"line": anchor, "pragma": pragma, "guard": ln, "den": den})
                record["summary"] = AS_SUMMARY["guarded_precondition"] % record["args"]
                return record
        record.update(state="possible_div_by_zero", hint="supports",
                      badge=AS_BADGE["possible_div_by_zero"], badge_zh=AS_BADGE_ZH["possible_div_by_zero"],
                      args={"line": anchor, "pragma": pragma, "guard": anchor, "den": den})
        record["summary"] = AS_SUMMARY["possible_div_by_zero"] % record["args"]
        return record

    if detector == "narrowing-cast":
        cm = AS_NARROW_CAST.search(line_txt)
        operand = cm.group(2) if cm else "value"
        for ln, txt in body:
            if ln >= anchor:
                break
            if ("require" in txt or "revert" in txt or "SafeCast" in txt) and re.search(r"\b%s\b" % re.escape(operand), txt):
                record.update(state="guarded_precondition", hint="contradicts",
                              badge=AS_BADGE["guarded_precondition"], badge_zh=AS_BADGE_ZH["guarded_precondition"],
                              evidence_lines=[ln, anchor],
                              args={"line": anchor, "pragma": pragma, "guard": ln, "den": operand})
                record["summary"] = AS_SUMMARY["guarded_precondition"] % record["args"]
                return record
        record.update(state="unsafe_narrowing_cast", hint="supports",
                      badge=AS_BADGE["unsafe_narrowing_cast"], badge_zh=AS_BADGE_ZH["unsafe_narrowing_cast"],
                      args={"line": anchor, "pragma": pragma, "guard": anchor, "den": operand})
        record["summary"] = AS_SUMMARY["unsafe_narrowing_cast"] % record["args"]
        return record

    # Overflow/underflow detectors (`unguarded-arithmetic`, `unchecked-block-arithmetic`)
    if AS_SAFEMATH.search(line_txt):
        record.update(state="safe_safemath", hint="contradicts",
                      badge=AS_BADGE["safe_safemath"], badge_zh=AS_BADGE_ZH["safe_safemath"])
        record["summary"] = AS_SUMMARY["safe_safemath"] % record["args"]
        return record

    if (not pre08) and _in_unchecked(span, src_lines, anchor):
        record.update(state="unchecked_block_arith", hint="supports",
                      badge=AS_BADGE["unchecked_block_arith"], badge_zh=AS_BADGE_ZH["unchecked_block_arith"])
        record["summary"] = AS_SUMMARY["unchecked_block_arith"] % record["args"]
        return record

    if not pre08:
        record.update(state="safe_checked_08", hint="contradicts",
                      badge=AS_BADGE["safe_checked_08"], badge_zh=AS_BADGE_ZH["safe_checked_08"])
        record["summary"] = AS_SUMMARY["safe_checked_08"] % record["args"]
        return record

    if ("-" in line_txt) and ("+" not in line_txt) and ("*" not in line_txt) and not AS_TAUTOLOGY.search(line_txt):
        for ln, txt in body:
            if anchor - 3 <= ln < anchor and not AS_TAUTOLOGY.search(txt) and AS_GUARD_BOUND.search(txt):
                record.update(state="guarded_precondition", hint="contradicts",
                              badge=AS_BADGE["guarded_precondition"], badge_zh=AS_BADGE_ZH["guarded_precondition"],
                              evidence_lines=[ln, anchor],
                              args={"line": anchor, "pragma": pragma, "guard": ln, "den": "operands"})
                record["summary"] = AS_SUMMARY["guarded_precondition"] % record["args"]
                return record

    record.update(state="pre08_raw_arith", hint="supports",
                  badge=AS_BADGE["pre08_raw_arith"], badge_zh=AS_BADGE_ZH["pre08_raw_arith"])
    record["summary"] = AS_SUMMARY["pre08_raw_arith"] % record["args"]
    return record


def evidence(detector, lines, fn_sig, src_lines, path=None, project_root=None):
    """Single entry: pick the evidence card that fits this detector family."""
    d = detector or ""
    if d.startswith("arbitrary-send"):
        return provenance(d, lines, fn_sig, src_lines)
    if d.startswith("reentrancy"):
        return reentrancy_order(d, lines, fn_sig, src_lines)
    if d == "unchecked-transfer":
        return token_return_flow(d, lines, fn_sig, src_lines, path=path, project_root=project_root)
    if d.startswith("unchecked") and d != "unchecked-block-arithmetic":
        return return_check(d, lines, fn_sig, src_lines)
    if d in ARITH_DETECTORS:
        return arithmetic_safety(d, lines, fn_sig, src_lines)
    if d == "divide-before-multiply":
        return division_precision(d, lines, fn_sig, src_lines)
    if d == "calls-loop":
        return loop_call(d, lines, fn_sig, src_lines)
    if d == "tx-origin":
        return origin_check(d, lines, fn_sig, src_lines)
    if "timestamp" in d:
        return timestamp_use(d, lines, fn_sig, src_lines)
    return None
