"""Pure 7B zero-shot Two-Stage CoT independent vulnerability detection.

Shared module for both the offline 52-window Code4rena benchmark and the on-demand
`POST /api/discover` web endpoint. Completely decoupled from Slither triage
(`run_pipeline.py`) and rule-based pattern recall (`recall_patterns.py`), with
1-line / parameter fallback to proven `single_stage` (`base_ctx_cot`).

Usage (local dry-run, zero GPU):
    python discover_cot.py --dry-run demo/examples/reentrancy_insecure.sol
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import gpu_config
import make_windows_7b as mw
import source_index as si

VALID_CATS = {
    "access_control", "arithmetic", "bad_randomness", "denial_of_service",
    "front_running", "other", "reentrancy", "short_addresses",
    "time_manipulation", "unchecked_low_level_calls",
}

# Proven Stage-A prompt (`base_ctx_cot`: 14/32 Code4rena pos, 0/20 FP) kept as instant single_stage fallback.
SYSTEM_SINGLE_STAGE = (
    "You are a senior smart contract security auditor reviewing a target Solidity function together with its "
    "contract context (inheritance, state variables, applied modifiers, and called internal helpers).\n"
    "Use ONLY the provided lines and context. Every source line is prefixed with its 1-based line number.\n\n"
    "Reply in TWO sections:\n"
    "[Mechanism Audit]\n"
    "Concisely check these 4 dimensions (1 short bullet each):\n"
    "1. Access control & caller privileges (verify applied modifiers and base-contract guards; do NOT flag functions already gated by a caller check or owner/controller modifier as missing access control).\n"
    "2. External calls & reentrancy (CEI state-update order, callbacks, nonReentrant).\n"
    "3. Arithmetic, precision & DoS bounds (div-before-mul, division by zero, unchecked/underflow, unbounded loops).\n"
    "4. Logic/state invariants & false-positive discipline (only report concrete, defensible vulnerabilities clearly evidenced in [Target Function]; do NOT report benign getters, standard admin setters, or speculative remarks).\n\n"
    "[Findings]\n"
    "Output either NONE on its own line, OR one finding per line as:\n"
    "category | line | quote\n"
    "- category MUST be one of: access_control, arithmetic, bad_randomness, denial_of_service, front_running, other, reentrancy, short_addresses, time_manipulation, unchecked_low_level_calls.\n"
    "- line MUST be an integer line number inside [Target Function].\n"
    "- quote MUST be copied verbatim from that exact line (without the line-number prefix).\n"
    "Do not emit any other headings or Markdown code fences after [Findings]."
)

# Stage 1 Lens A: Arithmetic, External Calls, Reentrancy, DoS & Time/Randomness (explicitly excludes access_control)
SYSTEM_LENS_ARITH_EXT = (
    "You are a senior smart contract security auditor conducting a focused technical audit of a target Solidity "
    "function together with its contract context (pragma, inheritance, state variables, modifiers, and internal helpers).\n"
    "Use ONLY the provided lines and context. Every source line is prefixed with its 1-based line number.\n\n"
    "Reply in TWO sections:\n"
    "[Mechanism Audit]\n"
    "Concisely inspect these 4 technical failure modes (1 short bullet each):\n"
    "1. Arithmetic & precision: division before multiplication (precision loss), division by zero, unchecked/underflow/overflow "
    "(note: Solidity >=0.8 automatically checks standard `+`, `-`, `*` unless inside `unchecked {}` or explicit downcasting/truncation).\n"
    "2. External calls & reentrancy: state updates occurring after external `.call`/value transfers (CEI violation), missing `nonReentrant` "
    "guard, callback hijack, or ignored return values on low-level `.call`/`.send` or ERC-20 `transfer`/`transferFrom`.\n"
    "3. DoS & unbounded loops: caller-growable loops executing external calls or unbounded gas consumption, or forced revert blocking withdrawal/settlement.\n"
    "4. Time, randomness & front-running: exploitable `block.timestamp` strict equality/manipulation or predictable `blockhash`/`block.timestamp` randomness.\n"
    "IMPORTANT: Do NOT report `access_control` findings in this pass (a separate pass handles authorization). "
    "Only report concrete, defensible bugs clearly evidenced in [Target Function]; do NOT flag benign getters or speculative issues.\n\n"
    "[Findings]\n"
    "Output either NONE on its own line, OR one finding per line as:\n"
    "category | line | quote\n"
    "- category MUST be one of: arithmetic, bad_randomness, denial_of_service, front_running, other, reentrancy, short_addresses, time_manipulation, unchecked_low_level_calls.\n"
    "- line MUST be an integer line number inside [Target Function].\n"
    "- quote MUST be copied verbatim from that exact line (without the line-number prefix).\n"
    "Do not emit any other headings or Markdown code fences after [Findings]."
)

# Stage 1 Lens B: Access Control & Protocol State Invariants
SYSTEM_LENS_AUTH_INV = (
    "You are a senior smart contract security auditor conducting a focused authorization and state-invariant audit "
    "of a target Solidity function together with its contract context.\n"
    "Use ONLY the provided lines and context. Every source line is prefixed with its 1-based line number.\n\n"
    "Reply in TWO sections:\n"
    "[Mechanism Audit]\n"
    "Concisely check these 3 dimensions (1 short bullet each):\n"
    "1. Caller privileges & guards: inspect applied modifiers, inherited guards, and `require`/`if (msg.sender ...)` checks in [Target Function] and [Called Internal Helpers].\n"
    "2. False-positive discipline: `internal`/`private` functions are NOT directly callable externally; `view`/`pure` functions cannot mutate state; "
    "user-facing permissionless actions (`deposit`, `withdraw`, `buy`, `sell`, `claim`, `swap`, `transfer`, `liquidate`, `repay`) scoped to `msg.sender` are intentionally unguarded.\n"
    "3. Privileged state or broken invariants: flag missing authorization ONLY on privileged admin/config/upgrade/init/mint/burn/sweep/registry/controller "
    "state mutations, OR concrete broken state invariants (e.g., accounting corruption, uninitialized address/parameter overwrite, bypassable validation).\n\n"
    "[Findings]\n"
    "Output either NONE on its own line, OR one finding per line as:\n"
    "category | line | quote\n"
    "- category MUST be one of: access_control, other, arithmetic, denial_of_service, front_running, reentrancy.\n"
    "- line MUST be an integer line number inside [Target Function].\n"
    "- quote MUST be copied verbatim from that exact line (without the line-number prefix).\n"
    "Do not emit any other headings or Markdown code fences after [Findings]."
)

# Stage 2 Adversarial Verifier (Critic)
SYSTEM_CRITIC = (
    "You are a skeptical senior smart contract security reviewer vetting a proposed candidate vulnerability.\n"
    "You are given the contract context, [Target Function], and ONE [Proposed Candidate Finding] from Stage 1.\n"
    "Your job is to attempt to FALSIFY the candidate and prevent false positives.\n\n"
    "Verify these 4 checks carefully:\n"
    "1. Access-control falsification: If the candidate is `access_control`, is [Target Function] `internal`/`private`/`view`/`pure`, "
    "already gated by a modifier or caller check (`msg.sender == ...`, `onlyOwner`, `onlyController`, etc.), or an intentional permissionless user/protocol entry point? If YES -> REJECT.\n"
    "2. Solidity 0.8 arithmetic falsification: If the candidate is `arithmetic` and claims simple `+`/`-`/`*` overflow/underflow in "
    "`pragma solidity ^0.8` or `>=0.8` outside `unchecked {}` (and NOT division-by-zero, division-before-multiplication, or unsafe downcast) -> REJECT.\n"
    "3. Concrete exploitability: Does the cited line actually establish a concrete, reachable vulnerability mechanism rather than a generic stylistic remark, "
    "benign admin setter, or speculative missing-check comment with no exploit? If speculative -> REJECT.\n"
    "4. Line & mechanism consistency: Does the quoted line actually perform the vulnerable operation claimed?\n\n"
    "Reply in EXACTLY two sections:\n"
    "[Verification]\n"
    "2-4 concise sentences testing whether a concrete exploit holds or can be refuted.\n\n"
    "[Decision]\n"
    "Output ONE line ONLY, either:\n"
    "CONFIRM | <category> | <one-sentence concrete exploit/impact>\n"
    "or:\n"
    "REJECT | <one-sentence refutation>"
)

HEADER_SKIP = {
    "public", "external", "internal", "private", "view", "pure", "payable",
    "virtual", "override", "returns", "memory", "calldata", "storage",
    "function", "constructor", "fallback", "receive",
}
CALLEE_SKIP = {
    "if", "for", "while", "require", "assert", "revert", "emit", "return",
    "keccak256", "sha256", "abi", "encode", "encodePacked", "encodeWithSelector",
    "encodeWithSignature", "decode", "address", "uint", "uint256", "uint128",
    "uint96", "uint64", "uint32", "uint16", "uint8", "int256", "int24", "int128",
    "bool", "bytes", "bytes32", "bytes4", "string", "payable", "type", "min",
    "max", "super", "ecrecover", "addmod", "mulmod", "blockhash", "Balance",
}

MOD_TOKEN_RE = re.compile(r"\b([A-Za-z_]\w*)\b(?:\s*\([^)]*\))?")
CALL_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*\(")
PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
SPECIAL_FN_RE = re.compile(r"\b(constructor|fallback|receive)\s*\(([^;{]*)\)([^{;]*)\{")


def gpu_reachable(timeout=4.0):
    return gpu_config.gpu_reachable(timeout=timeout)


def strip_comments_keep_lines(text):
    """Strip // and /* */ comments while preserving 1-based line numbers and original identifiers."""
    def replace(m):
        word = m[0]
        if word.startswith(("//", "/*")):
            return " " + "\n" * word.count("\n")
        return word

    return [ln.rstrip() for ln in mw.LEX.sub(replace, text).split("\n")]


def parse_stripped_contracts(path_or_text, path_label="<memory>"):
    """Parse contracts, functions (including constructor/fallback/receive), and modifiers on comment-stripped source."""
    if isinstance(path_or_text, Path):
        raw = path_or_text.read_text(encoding="utf-8", errors="replace")
        path_label = str(path_or_text)
    else:
        raw = str(path_or_text)
    pragma_m = PRAGMA_RE.search(raw)
    pragma = pragma_m.group(0).strip() if pragma_m else ""
    text = "\n".join(strip_comments_keep_lines(raw))
    contracts = {}
    for match in si.CONTRACT_RE.finditer(text):
        kind, name, spec = match.group(1), match.group(2), match.group(3)
        open_idx = match.end() - 1
        close_idx = si._span(text, open_idx)
        bases = []
        found = si.BASE_RE.search(spec)
        if found:
            for part in found.group(1).split(","):
                base = part.strip().split("(")[0].strip()
                if base:
                    bases.append(base)
        funcs = {}
        # Standard named functions
        for fm in si.FUNC_RE.finditer(text, open_idx, close_idx):
            fname = fm.group(1)
            fbody_open = fm.end() - 1
            fbody_close = si._span(text, fbody_open)
            start_ln = si._line_of(text, fm.start())
            end_ln = si._line_of(text, fbody_close)
            key = fname if fname not in funcs else f"{fname}@{start_ln}"
            funcs[key] = {
                "name": fname,
                "line": start_ln,
                "end_line": end_ln,
                "header": (fm.group(0) or "").split("{")[0].strip(),
                "body": text[fbody_open:fbody_close + 1],
                "body_start": fbody_open,
            }
        # Special functions (constructor / fallback / receive)
        for sm in SPECIAL_FN_RE.finditer(text, open_idx, close_idx):
            fname = sm.group(1)
            fbody_open = sm.end() - 1
            fbody_close = si._span(text, fbody_open)
            start_ln = si._line_of(text, sm.start())
            end_ln = si._line_of(text, fbody_close)
            key = fname if fname not in funcs else f"{fname}@{start_ln}"
            funcs[key] = {
                "name": fname,
                "line": start_ln,
                "end_line": end_ln,
                "header": (sm.group(0) or "").split("{")[0].strip(),
                "body": text[fbody_open:fbody_close + 1],
                "body_start": fbody_open,
            }
        mods = {}
        for mm in si.MOD_RE.finditer(text, open_idx, close_idx):
            mname = mm.group(1)
            mopen = mm.end() - 1
            mclose = si._span(text, mopen)
            mods[mname] = {
                "line": si._line_of(text, mm.start()),
                "header": (mm.group(0) or "").split("{")[0].strip(),
                "body": text[mopen:mclose + 1],
            }
        contracts[name] = {
            "kind": kind,
            "name": name,
            "bases": bases,
            "line": si._line_of(text, match.start()),
            "end_line": si._line_of(text, close_idx),
            "funcs": funcs,
            "mods": mods,
        }
    return {"path": path_label, "pragma": pragma, "text": text, "contracts": contracts}


def fmt_lines(lines, lo_1, hi_1):
    out = []
    for i in range(max(0, lo_1 - 1), min(hi_1, len(lines))):
        t = lines[i].rstrip()
        out.append(f"{i + 1}: {t}" if t.strip() else "")
    return "\n".join(out)


def _first_member_line(cinfo, target_start):
    lines = [target_start]
    for f in cinfo["funcs"].values():
        lines.append(f["line"])
    for mod in (cinfo.get("mods") or {}).values():
        lines.append(mod["line"])
    return min(lines)


def extract_state_block(cleaned, contract_info, first_member_line, max_lines=40):
    """Extract contract-level state declarations, structs, errors, enums, events preceding functions."""
    cs = contract_info["line"]
    hi = min(first_member_line - 1, cs + 140)
    kept = []
    for ln_no in range(cs + 1, hi + 1):
        txt = cleaned[ln_no - 1]
        if not txt.strip():
            continue
        if re.match(r"^\s*(function|constructor|modifier|fallback|receive)\b", txt):
            break
        kept.append(f"{ln_no}: {txt}")
        if len(kept) >= max_lines:
            break
    return "\n".join(kept)


def extract_applied_modifiers(header, func_name):
    idx = header.find(")")
    tail = header[idx + 1:] if idx != -1 else ""
    tail = re.sub(r"\breturns\s*\([^)]*\)", " ", tail)
    mods = []
    for m in MOD_TOKEN_RE.finditer(tail):
        tok = m.group(1)
        if tok in HEADER_SKIP or tok == func_name or tok in mods:
            continue
        mods.append(tok)
    return mods


def extract_called_helpers(body, func_name, max_calls=4):
    helpers = []
    for m in CALL_RE.finditer(body):
        name = m.group(1)
        if name == func_name or name in CALLEE_SKIP or name in helpers:
            continue
        helpers.append(name)
        if len(helpers) >= max_calls * 2:
            break
    return helpers


def cap_lines(text, max_lines):
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text
    return "\n".join(lines[:max_lines] + ["// ... (truncated)"])


def build_structured_context(graph, cleaned, contract_name, cinfo, fn_name, f, start, end, pragma="", budget=10500):
    """Build structured context block matching the Code4rena MVP format plus optional pragma."""
    chain_names = [n for n, _ in graph.chain(contract_name)] if graph else [contract_name]
    if not chain_names:
        chain_names = [contract_name]
    contract_hdr = cleaned[cinfo["line"] - 1].strip()
    sec_contract = (f"Pragma: {pragma}\n" if pragma else "") + f"{cinfo['line']}: {contract_hdr}\nInheritance chain: " + " -> ".join(chain_names)

    fm_line = _first_member_line(cinfo, start)
    state_txt = extract_state_block(cleaned, cinfo, fm_line, max_lines=40)

    mod_names = extract_applied_modifiers(f["header"], fn_name)
    resolved_mods = []
    for mn in mod_names:
        md = graph.modifier(contract_name, [mn]) if graph else None
        if not md and mn in (cinfo.get("mods") or {}):
            loc = cinfo["mods"][mn]
            md = {"path": "", "contract": contract_name, "name": mn, "line": loc["line"], "body": loc["body"]}
        if md:
            if md.get("path") and Path(md["path"]).exists():
                mod_lines = strip_comments_keep_lines(Path(md["path"]).read_text(encoding="utf-8", errors="replace"))
                pname = Path(md["path"]).name
            else:
                mod_lines = cleaned
                pname = "current.sol"
            mlines = md["body"].count("\n") + 1
            snippet = fmt_lines(mod_lines, md["line"], min(md["line"] + mlines - 1, md["line"] + 17))
            resolved_mods.append(f"// modifier {mn} in {md['contract']} ({pname}:{md['line']})\n{snippet}")

    callees = extract_called_helpers(f["body"], fn_name)
    resolved_helpers = []
    for cn in callees:
        fn = graph.function(contract_name, [cn]) if graph else None
        if not fn and cn in (cinfo.get("funcs") or {}):
            loc = cinfo["funcs"][cn]
            fn = {"path": "", "contract": contract_name, "name": cn, "line": loc["line"], "body": loc["body"]}
        if fn:
            if fn.get("path") and Path(fn["path"]).exists():
                flines = strip_comments_keep_lines(Path(fn["path"]).read_text(encoding="utf-8", errors="replace"))
                pname = Path(fn["path"]).name
            else:
                flines = cleaned
                pname = "current.sol"
            body_cnt = fn["body"].count("\n") + 1
            snippet = fmt_lines(flines, fn["line"], min(fn["line"] + body_cnt - 1, fn["line"] + 23))
            resolved_helpers.append(f"// helper {cn} in {fn['contract']} ({pname}:{fn['line']})\n{snippet}")
            if len(resolved_helpers) >= 4:
                break

    target_block = fmt_lines(cleaned, start, end)

    def _assemble(st, mods, hps):
        parts = [f"[Contract & Inheritance]\n{sec_contract}"]
        if st:
            parts.append(f"[State Variables & Types]\n{st}")
        parts.append("[Applied Modifiers]\n" + ("\n\n".join(mods) if mods else "(none)"))
        if hps:
            parts.append("[Called Internal Helpers]\n" + "\n\n".join(hps))
        parts.append(f"[Target Function (lines {start}-{end})]\n{target_block}")
        return "\n\n".join(parts)

    user_txt = _assemble(state_txt, resolved_mods, resolved_helpers)
    if len(user_txt) > budget and resolved_helpers:
        resolved_helpers = [cap_lines(h, 12) for h in resolved_helpers[:2]]
        user_txt = _assemble(state_txt, resolved_mods, resolved_helpers)
    if len(user_txt) > budget:
        state_txt = cap_lines(state_txt, 20)
        user_txt = _assemble(state_txt, resolved_mods, [])

    stats = {
        "has_bases": len(chain_names) > 1,
        "mods_resolved": len(resolved_mods),
        "helpers_resolved": len(resolved_helpers),
        "chars": len(user_txt),
    }
    return user_txt, stats


def make_stage1_prompts(user_ctx, mode="single_stage"):
    if mode == "single_stage":
        return [
            {
                "lens": "single_cot",
                "messages": [
                    {"role": "system", "content": SYSTEM_SINGLE_STAGE},
                    {"role": "user", "content": user_ctx},
                ],
            }
        ]
    return [
        {
            "lens": "arith_ext",
            "messages": [
                {"role": "system", "content": SYSTEM_LENS_ARITH_EXT},
                {"role": "user", "content": user_ctx},
            ],
        },
        {
            "lens": "auth_inv",
            "messages": [
                {"role": "system", "content": SYSTEM_LENS_AUTH_INV},
                {"role": "user", "content": user_ctx},
            ],
        },
    ]


def _is_trivial_getter(f):
    hdr = f["header"]
    lines = max(1, f["end_line"] - f["line"] + 1)
    if not re.search(r"\b(view|pure)\b", hdr):
        return False
    if lines > 3:
        return False
    body = f["body"]
    if any(op in body for op in ("/", "%", ".call", ".delegatecall", "for ", "while ")):
        return False
    return True


def _fn_priority(f):
    hdr = f["header"]
    is_ext = 0 if re.search(r"\b(external|public)\b", hdr) or f["name"] in ("fallback", "receive") else 1
    is_view = 1 if re.search(r"\b(view|pure)\b", hdr) else 0
    return (is_ext, is_view, f["line"])


def extract_file_targets(path, project_root=None, rel_name=None, mode="single_stage", max_funcs=12):
    """Extract target function items from one .sol file ready for discover_cot_runner.py."""
    path = Path(path).resolve()
    root = Path(project_root).resolve() if project_root else path.parent
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_comments_keep_lines(raw_text)
    pf = parse_stripped_contracts(raw_text, path_label=str(path))
    pragma = pf.get("pragma", "")
    graph = si.Graph(root, path)
    rel = rel_name or path.name

    candidates = []
    for cname, cinfo in pf["contracts"].items():
        if cinfo["kind"] == "interface":
            continue
        for fkey, f in cinfo["funcs"].items():
            if _is_trivial_getter(f):
                continue
            candidates.append((_fn_priority(f), cname, cinfo, fkey, f))

    candidates.sort(key=lambda x: x[0])
    items = []
    for _, cname, cinfo, fkey, f in candidates[:max_funcs]:
        start, end = f["line"], min(f["end_line"], f["line"] + 99)
        fn_short = f["name"]
        user_ctx, stats = build_structured_context(
            graph, cleaned, cname, cinfo, fn_short, f, start, end, pragma=pragma
        )
        window_lines = {str(ln): cleaned[ln - 1] for ln in range(start, end + 1) if 1 <= ln <= len(cleaned)}
        items.append({
            "window_id": f"{rel}:{cname}.{fn_short}@{start}-{end}",
            "source_file": rel,
            "contract": cname,
            "func": fn_short,
            "start_line": start,
            "end_line": end,
            "pragma": pragma,
            "user_ctx": user_ctx,
            "window_lines": window_lines,
            "ctx_stats": stats,
            "stage1_prompts": make_stage1_prompts(user_ctx, mode=mode),
            "critic_system": SYSTEM_CRITIC,
        })
    return items, raw_text.splitlines()


def extract_project_targets(source_root, rel_files, mode="single_stage", max_files=4, max_funcs=12):
    """Collect up to max_funcs targets across up to max_files project .sol files."""
    root = Path(source_root).resolve()
    items = []
    raw_lines_by_file = {}
    for rel in rel_files[:max_files]:
        fp = root / rel
        if not fp.exists():
            continue
        remaining = max_funcs - len(items)
        if remaining <= 0:
            break
        file_items, raw_lines = extract_file_targets(fp, project_root=root, rel_name=rel, mode=mode, max_funcs=remaining)
        items.extend(file_items)
        raw_lines_by_file[rel] = raw_lines
    return items, raw_lines_by_file


# ---- Shared parsing, strict grounding & Critic decision helpers ----

def _norm(s):
    return re.sub(r"\s+", " ", (s or "").strip())


def extract_findings_block(resp):
    txt = (resp or "").strip()
    m = re.search(r"(?:\[Findings\]|\*\*Findings\*\*|Findings:)\s*\n(.*)", txt, re.S | re.I)
    if m:
        body = m.group(1).strip()
        body = re.sub(r"^```[a-zA-Z]*\s*\n?", "", body)
        body = re.sub(r"\n?```\s*$", "", body)
        return body.strip()
    lines = []
    for ln in txt.splitlines():
        s = ln.strip()
        if s == "NONE" or ("|" in s and s.split("|", 1)[0].strip().lower() in VALID_CATS):
            lines.append(s)
    return "\n".join(lines)


def extract_audit_reasoning(resp):
    txt = (resp or "").strip()
    m = re.search(r"\[Mechanism Audit\]\s*\n(.*?)(?=\n\s*(?:\[Findings\]|\*\*Findings\*\*|Findings:)|$)", txt, re.S | re.I)
    if m:
        return m.group(1).strip()
    return txt.split("[Findings]", 1)[0].strip()[:1200]


def parse_findings(text):
    findings = []
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s or s.upper() == "NONE" or s in ("[]", "```"):
            continue
        parts = [p.strip() for p in s.split("|", 2)]
        if len(parts) < 3:
            continue
        cat = parts[0].lower()
        if cat not in VALID_CATS:
            continue
        digits = re.sub(r"[^0-9]", "", parts[1])
        if not digits:
            continue
        ln_no = int(digits)
        quote = _norm(parts[2].strip().strip("`"))
        if quote:
            findings.append({"category": cat, "line": ln_no, "quote": quote})
    return findings


def is_grounded(finding, window_lines, start, end, tol=0):
    ln = finding["line"]
    if not (start - tol <= ln <= end + tol):
        return False
    q = finding["quote"]
    for cand_ln in range(max(start, ln - tol), min(end, ln + tol) + 1):
        src = window_lines.get(str(cand_ln))
        if src is None:
            src = window_lines.get(cand_ln, "")
        if q and q in _norm(src):
            return True
    return False


def parse_critic_decision(resp):
    txt = (resp or "").strip()
    verif = ""
    vm = re.search(r"\[Verification\]\s*\n(.*?)(?=\n\s*\[Decision\]|$)", txt, re.S | re.I)
    if vm:
        verif = vm.group(1).strip()
    dm = re.search(r"\[Decision\]\s*\n(.*)", txt, re.S | re.I)
    dec_block = dm.group(1).strip() if dm else txt.splitlines()[-1].strip() if txt else ""

    for ln in dec_block.splitlines():
        s = ln.strip()
        if not s:
            continue
        up = s.upper()
        if up.startswith("CONFIRM"):
            parts = [p.strip() for p in s.split("|", 2)]
            cat = parts[1].lower() if len(parts) >= 2 and parts[1].lower() in VALID_CATS else None
            summary = parts[2] if len(parts) >= 3 else (parts[1] if len(parts) == 2 else "Confirmed by Critic.")
            return {"decision": "CONFIRM", "category": cat, "summary": summary, "reasoning": verif or txt[:600]}
        if up.startswith("REJECT"):
            parts = [p.strip() for p in s.split("|", 1)]
            summary = parts[1] if len(parts) >= 2 else "Rejected by Critic."
            return {"decision": "REJECT", "category": None, "summary": summary, "reasoning": verif or txt[:600]}

    return {
        "decision": "REJECT",
        "category": None,
        "summary": "Ambiguous Critic output; rejected conservatively.",
        "reasoning": verif or txt[:600],
    }


def _slither_overlaps(source_file, line_no, slither_findings):
    for f in (slither_findings or []):
        sf = f.get("source_file") or ""
        if source_file and sf and Path(sf).name != Path(source_file).name:
            continue
        lines = f.get("lines") or []
        if not lines:
            continue
        lo, hi = min(lines), max(lines)
        if lo - 3 <= line_no <= hi + 3:
            return True
    return False


def _run_remote_discover(items, mode, tag):
    if not gpu_reachable():
        raise RuntimeError(gpu_config.unavailable_reason())
    model_arg = gpu_config.resolve_model_arg()
    runner_local = ROOT / "discover_cot_runner.py"
    if not runner_local.exists():
        runner_local = ROOT / ".tmp" / "discover_cot_runner.py"
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        in_path = work / f"disc-in-{tag}.jsonl"
        out_path = work / f"disc-out-{tag}.jsonl"
        in_path.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in items), encoding="utf-8")

        if gpu_config.exec_mode() == "local":
            cmd = [
                sys.executable, str(runner_local),
                str(in_path), str(out_path),
                "--mode", mode, "--batch", "4",
            ]
            if model_arg:
                cmd.extend(["--model", model_arg])
            r_run = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
            if r_run.returncode:
                raise RuntimeError("local discover_cot_runner failed: " + (r_run.stderr or r_run.stdout)[-400:])
            return [json.loads(ln) for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

        rhost = gpu_config.remote_host()
        rdir = gpu_config.remote_dir()
        rpy = gpu_config.remote_py()
        ssh_base = gpu_config.ssh_base()
        scp_base = gpu_config.scp_base()
        remote_prod = rdir + "/product"

        subprocess.run(ssh_base + ["mkdir -p " + remote_prod], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)
        # Ensure runner is synced to remote root before execution
        if runner_local.exists():
            r_sync = subprocess.run(scp_base + [str(runner_local), f"{rhost}:{rdir}/discover_cot_runner.py"],
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            if r_sync.returncode:
                raise RuntimeError("runner upload failed: " + (r_sync.stderr or r_sync.stdout)[-300:])

        r_up = subprocess.run(scp_base + [str(in_path), f"{rhost}:{remote_prod}/{in_path.name}"],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        if r_up.returncode:
            raise RuntimeError("discover prompt upload failed: " + (r_up.stderr or r_up.stdout)[-300:])

        model_flag = f" --model {model_arg}" if model_arg else ""
        cmd = (f"cd {rdir} && {rpy} discover_cot_runner.py "
               f"product/{in_path.name} product/{out_path.name} --mode {mode} --batch 4{model_flag}")
        r_run = subprocess.run(ssh_base + [cmd], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=900)
        if r_run.returncode:
            raise RuntimeError("remote discover_cot_runner failed: " + (r_run.stderr or r_run.stdout)[-400:])

        r_dn = subprocess.run(scp_base + [f"{rhost}:{remote_prod}/{out_path.name}", str(out_path)],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        if r_dn.returncode:
            raise RuntimeError("discover result download failed: " + (r_dn.stderr or r_dn.stdout)[-300:])
        return [json.loads(ln) for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def run_live_discover(source_root, rel_files, slither_findings, mode="single_stage"):
    """Run on-demand pure-7B CoT scan on uploaded contract/project and return structured UI payload."""
    t0 = time.time()
    if mode not in ("two_stage", "single_stage"):
        mode = "single_stage"
    items, raw_lines_by_file = extract_project_targets(source_root, rel_files, mode=mode, max_files=4, max_funcs=12)
    if not items:
        return {
            "mode": mode,
            "model": "Qwen2.5-Coder-7B-Instruct (4-bit, zero-shot CoT)",
            "functions_scanned": 0,
            "raw_candidates": 0,
            "confirmed_count": 0,
            "rejected_count": 0,
            "elapsed_seconds": round(time.time() - t0, 1),
            "findings": [],
            "rejected": [],
        }

    tag = str(int(time.time() * 1000))
    out_rows = _run_remote_discover(items, mode=mode, tag=tag)
    item_map = {it["window_id"]: it for it in items}

    findings = []
    rejected = []
    raw_candidates = 0

    for row in out_rows:
        wid = row["window_id"]
        meta = item_map.get(wid) or {}
        rel = meta.get("source_file", "")
        raw_lines = raw_lines_by_file.get(rel) or []
        raw_candidates += len(row.get("stage1_grounded") or [])

        for f in (row.get("final_findings") or []):
            ln = int(f["line"])
            lo, hi = max(1, ln - 4), min(len(raw_lines), ln + 4) if raw_lines else (ln, ln)
            snippet = [{"n": n, "text": raw_lines[n - 1] if 0 < n <= len(raw_lines) else ""}
                       for n in range(lo, hi + 1)]
            findings.append({
                "source_file": rel,
                "contract": meta.get("contract", ""),
                "func": meta.get("func", ""),
                "category": f["category"],
                "line": ln,
                "quote": f["quote"],
                "lens": f.get("lens", ""),
                "slither_overlap": _slither_overlaps(rel, ln, slither_findings),
                "audit_reasoning": f.get("audit_reasoning", ""),
                "critic_reasoning": f.get("critic_reasoning", ""),
                "critic_summary": f.get("critic_summary", ""),
                "snippet": snippet,
            })

        for rj in (row.get("rejected_findings") or []):
            rejected.append({
                "source_file": rel,
                "contract": meta.get("contract", ""),
                "func": meta.get("func", ""),
                "category": rj["category"],
                "line": int(rj["line"]),
                "quote": rj["quote"],
                "lens": rj.get("lens", ""),
                "critic_summary": rj.get("critic_summary", ""),
                "critic_reasoning": rj.get("critic_reasoning", ""),
            })

    return {
        "mode": mode,
        "model": "Qwen2.5-Coder-7B-Instruct (4-bit, zero-shot CoT)",
        "functions_scanned": len(items),
        "raw_candidates": raw_candidates,
        "confirmed_count": len(findings),
        "rejected_count": len(rejected),
        "elapsed_seconds": round(time.time() - t0, 1),
        "findings": findings,
        "rejected": rejected,
    }


def _dry_run():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", type=Path, required=True, help="Extract CoT targets locally without GPU")
    ap.add_argument("--mode", choices=["two_stage", "single_stage"], default="single_stage")
    ap.add_argument("--max-funcs", type=int, default=12)
    args = ap.parse_args()
    items, _ = extract_file_targets(args.dry_run, mode=args.mode, max_funcs=args.max_funcs)
    summary = {
        "file": str(args.dry_run),
        "mode": args.mode,
        "functions_extracted": len(items),
        "pragma": items[0]["pragma"] if items else "",
        "max_chars": max((it["ctx_stats"]["chars"] for it in items), default=0),
        "targets": [
            {
                "window_id": it["window_id"],
                "chars": it["ctx_stats"]["chars"],
                "mods_resolved": it["ctx_stats"]["mods_resolved"],
                "helpers_resolved": it["ctx_stats"]["helpers_resolved"],
                "prompts": len(it["stage1_prompts"]),
            }
            for it in items
        ],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    _dry_run()
