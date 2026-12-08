"""Lightweight pattern-based recall: propose candidate sites Slither does not cover.

No model, no GPU: pure text/AST-lite scanning. Candidates are emitted in the same
JSONL shape as triage_scan, so the trained triage adapter can judge each one.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

FUNC_RE = re.compile(r"^\s*(function\s+(\w+)|constructor|fallback|receive)\b")
VIS_RE = re.compile(r"\b(public|external|internal|private)\b")
PRIV_VAR = re.compile(r"(owner|admin|governance|operator|minter|controller|beneficiary|feeAddress|pendingOwner)", re.I)
GUARD_MOD = re.compile(r"(onlyOwner|onlyAdmin|onlyGovernance|onlyRole|onlyMinter|auth|authorized|restricted|requiresAuth|onlyController)", re.I)
NARROW = re.compile(r"\b(uint8|uint16|uint24|uint32|uint48|uint56|uint64|uint96|uint112|uint128|uint160|uint192|uint224|int8|int16|int32|int64|int128)\s*\(")
LOWLEVEL = re.compile(r"\.\s*(call|delegatecall|send)\s*(?:[({]|\.\s*value)")
CHECKED = re.compile(r"(require|assert|if)\s*\(|=\s*\w+\.\s*(call|delegatecall|send)|bool\s+\w+\s*=|\(\s*bool\s+\w+\s*,")
TIMESTAMP = re.compile(r"\b(block\.timestamp|now)\b")
TRANSFER = re.compile(r"\.\s*(transfer|send|call)\s*[({]")
EXTCALL = re.compile(r"\.\s*(call|delegatecall|send)\s*[({]|\.\s*call\s*\.\s*value")
STATEWRITE = re.compile(r"\bdelete\s+\w+\s*\[|\w+(?:\.\w+|\[[^\]]*\])+\s*[-+*/]?=\s*[^=]")
ARITH_COMPOUND = re.compile(r"\b[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*|\s*\[[^\]]*\])*\s*(?:\+=|-=|\*=)\s*[^=]")
ARITH_BIN_ASSIGN = re.compile(r"\b[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*|\s*\[[^\]]*\])*\s*=\s*([^;]+);")
ARITH_TAUTOLOGY = re.compile(r"\b(?:require|assert)\s*\([^;]*-\s*[^;>]+>=\s*0\s*[,)]")
SAFEMATH_CALL = re.compile(r"\.\s*(add|sub|mul|div|mod|tryAdd|trySub|tryMul|tryDiv)\s*\(")
CONST_IMMUTABLE_DECL = re.compile(r"\b(?:constant|immutable)\b[^;=]*?\b([A-Za-z_]\w*)\s*(?:=|;)")
UPPER_CONST = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
DIV_MOD_OP = re.compile(r"(?<![/*])/(?![/*=])\s*([A-Za-z_]\w*|\d[\d_]*)|%\s*([A-Za-z_]\w*|\d[\d_]*)")
PRE08_GUARD_SUB = re.compile(r"\b(?:require|assert|if)\s*\([^)]*(?:>=|>|<|<=)")
UNCHECKED_START = re.compile(r"\bunchecked\s*\{")
TRIVIAL_INC = re.compile(r"^(?:\+\+[A-Za-z_]\w*|[A-Za-z_]\w*\+\+|--[A-Za-z_]\w*|[A-Za-z_]\w*--)$")
LENCHECK = re.compile(r"require\s*\(\s*0\s*<=|\.\s*length\s*(?:--|-\s*1)")
PARAMLOOP = re.compile(r"for\s*\([^;]*;\s*[^;]*?<\s*(\w+)\s*;")
RANDWEAK = re.compile(r"block\.(?:blockhash|difficulty)|(?:block\.number|block\.timestamp|\bnow\b)[^;]*(?:%|==|push\()")
PRAGMA = re.compile(r"pragma\s+solidity\s+([^;]+);")
RANDOM = re.compile(r"(keccak256|sha256|blockhash)\s*\([^)]*(block\.(timestamp|number|difficulty|coinbase)|difficulty)", re.S)
DELETE_ELEM = re.compile(r"\bdelete\s+\w+\s*\[")
MEM_ASSIGN = re.compile(r"(\w[\w\.\[\]]*)\s+memory\s+(\w+)\s*=\s*(\w+)\s*\[")
LOOP_LEN = re.compile(r"for\s*\([^;]*;\s*[^;]*\.\s*length\s*;")
VERIFY = re.compile(r"(ecrecover|verify|isValidSignature)\s*\(", re.I)
NONCE = re.compile(r"\bnonce\b", re.I)
ERC20_STMT = re.compile(r"^\s*[A-Za-z_][\w\.\[\]]*\s*\.\s*(transfer|transferFrom|approve)\s*\([^;]*,[^;]*\)\s*;")
CHECKED_RET = re.compile(r"(require|assert|if|return|bool)\b")
DECL = re.compile(r"^\s*(?:mapping\s*\([^;]*\)|([A-Za-z_][\w\.]*))\s+(?:(?:public|private|internal|immutable|constant|override)\s+)*([A-Za-z_]\w*)\s*[;=]")
ERC20_TYPE = re.compile(r"(I?ERC20\w*|20$)", re.I)
NON_ERC20_TYPE = re.compile(r"(721|1155|NFT)", re.I)
CURRENCY_NAME = re.compile(r"(usdc|usdt|dai|weth|wmatic|reward|currency|underlying|payment|feetoken|erc20)", re.I)
BLOCKFIELD = re.compile(r"block\.(timestamp|number|difficulty|coinbase)")
INLINE_GUARD = re.compile(r"(msg\.sender\s*==|require\s*\([^)]*msg\.sender|_checkOwner|_checkRole|onlyOwner\s*\()")
CALL_NAME = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def inherited_guards(path, project_root=None):
    """Modifier/internal-function names in the inheritance chain that enforce a guard.

    A modifier defined in a base contract (or in a vendored library) is invisible to a
    text scan of one file, so `onlyKeeper` looks like no guard at all. The import graph
    resolves the name to its body and asks whether the body checks the caller.
    """
    try:
        import source_index
        return source_index.guard_names(source_index.graph_for(path, project_root))
    except Exception:
        return set(), set()


def functions(lines):
    """Yield (name, header_start, body_start, body_end, header_text, source_lines)."""
    i = 0
    n = len(lines)
    while i < n:
        m = FUNC_RE.match(lines[i])
        if not m:
            i += 1
            continue
        j = i
        header = []
        depth_seen = False
        while j < n and j < i + 14:
            header.append(lines[j])
            if "{" in lines[j]:
                depth_seen = True
                break
            j += 1
        if not depth_seen:
            i += 1
            continue
        depth = 0
        k = j
        while k < n:
            depth += lines[k].count("{") - lines[k].count("}")
            if depth <= 0:
                break
            k += 1
        name = m.group(2) or m.group(1)
        yield name, i + 1, j + 1, min(k + 1, n), " ".join(x.strip() for x in header), lines
        i = k + 1


def modifiers_of(header):
    tail = header.split(")", 1)[-1] if ")" in header else header
    tail = tail.split("{")[0]
    words = re.findall(r"[A-Za-z_]\w*", tail)
    return {w for w in words if w not in {"public", "external", "internal", "private", "view", "pure", "payable", "returns", "override", "virtual", "memory", "calldata", "storage"}}


NARROW_NARROW_OK = {"uint8", "uint16", "uint24", "uint32", "uint48", "uint56", "uint64", "uint96",
                     "int8", "int16", "int32", "int64"}


def unsafe_narrowing(s, allowed=None):
    """Keep a narrowing cast only when it truncates a computed value into a small type.

    address(uint160(x)), bytes1(uint8(x)) and constant packs are conversions, not
    downcasts of arithmetic; they are the bulk of the corpus noise.
    """
    m = NARROW.search(s)
    if not m or m.group(1) not in NARROW_NARROW_OK:
        return False
    if "bytes" in s.split("=")[0] or "bytes1(" in s or "bytes4(" in s or "abi.encode" in s:
        return False
    if "address(" in s and "uint160" not in s:
        return False
    arg = s[m.end():].split(")", 1)[0].strip()
    if arg.isdigit():
        return False
    if allowed is not None:
        names = re.findall(r"[A-Za-z_]\w*", arg)
        return any(n in allowed for n in names)
    return True


def declarations(lines):
    """Map a state variable name to its declared type, best effort."""
    out = {}
    for s in lines:
        m = DECL.match(s)
        if m and m.group(1) and m.group(1) not in {"return", "require", "if", "for", "while", "emit"}:
            out.setdefault(m.group(2), m.group(1))
    return out


def looks_erc20(s, match, decls):
    """Keep a bare token.transfer(...) only with positive ERC-20 evidence.

    ERC-721 transferFrom returns nothing, so 'return value ignored' is not a
    defect there; the declared type or the variable name has to say ERC-20.
    """
    lhs = s.split(".")[0].strip()
    var = lhs.split("[")[0].split(".")[-1]
    typ = decls.get(var, "")
    if NON_ERC20_TYPE.search(typ) or NON_ERC20_TYPE.search(var):
        return False
    if ERC20_TYPE.search(typ):
        return True
    return bool(CURRENCY_NAME.search(var))


def _strip_comment_str(line):
    """Strip inline comments and string literals so comments/URLs cannot trigger arithmetic patterns."""
    line = re.sub(r'"[^"\\]*(?:\\.[^"\\]*)*"', '""', line)
    line = re.sub(r"'[^'\\]*(?:\\.[^'\\]*)*'", "''", line)
    line = re.sub(r"/\*.*?\*/", " ", line)
    s = line.strip()
    if s.startswith(("*", "/*")):
        return ""
    return line.split("//", 1)[0]


def _file_constants(lines):
    """Collect constant and immutable variable names declared in the file."""
    out = set()
    for raw in lines:
        s = _strip_comment_str(raw)
        m = CONST_IMMUTABLE_DECL.search(s)
        if m:
            out.add(m.group(1))
    return out


def _block_line_sets(lines, bstart, bend):
    """Return (unchecked_lines, assembly_lines) inside a function body, excluding trivial `unchecked { ++i; }`."""
    unchecked_lines, asm_lines = set(), set()
    block_depth = 0
    u_stack, a_stack = [], []
    # Collect spans of each unchecked block first to filter single-statement ++i idioms
    u_spans = []
    for ln in range(bstart, bend + 1):
        code = _strip_comment_str(lines[ln - 1])
        prev_depth = block_depth
        if UNCHECKED_START.search(code):
            u_stack.append((ln, prev_depth + 1))
        if re.search(r"\bassembly\b\s*(?:\([^)]*\))?\s*\{", code):
            a_stack.append(prev_depth + 1)
        block_depth += code.count("{") - code.count("}")
        if a_stack:
            asm_lines.add(ln)
        while u_stack and block_depth < u_stack[-1][1]:
            st_ln, _ = u_stack.pop()
            u_spans.append((st_ln, ln))
        while a_stack and block_depth < a_stack[-1]:
            a_stack.pop()
    for st_ln, en_ln in u_spans:
        inner = []
        for ln in range(st_ln, en_ln + 1):
            c = _strip_comment_str(lines[ln - 1]).replace("unchecked", "").replace("{", "").replace("}", "").strip()
            for stmt in c.split(";"):
                st = stmt.strip()
                if st:
                    inner.append((ln, st))
        if len(inner) == 1 and TRIVIAL_INC.match(inner[0][1]):
            continue
        for ln in range(st_ln, en_ln + 1):
            unchecked_lines.add(ln)
    return unchecked_lines, asm_lines


def _has_zero_check(body_lines, lines, up_to_ln, ident):
    """True when `ident` is checked non-zero in the function before or on `up_to_ln`."""
    pat_nz = re.compile(r"\b%s\b\s*(?:!=|>)\s*0|\b0\s*(?:<|!=)\s*\b%s\b" % (re.escape(ident), re.escape(ident)))
    pat_eq0 = re.compile(r"\bif\s*\([^)]*(?:\b%s\b\s*==\s*0|\b0\s*==\s*\b%s\b)" % (re.escape(ident), re.escape(ident)))
    for bln in body_lines:
        if bln > up_to_ln:
            break
        code = _strip_comment_str(lines[bln - 1])
        if pat_nz.search(code) or pat_eq0.search(code):
            return True
    return False


def _has_arith_op(rhs):
    """True when assignment RHS has binary +, -, or * between runtime operands (not just unary or comparison)."""
    cleaned = re.sub(r"(==|!=|<=|>=|=>|\+\+|--)", " ", rhs)
    return bool(re.search(r"[A-Za-z0-9_)\]]\s*[-+*]\s*[A-Za-z0-9_(]", cleaned))


def _guarded_prev_lines(lines, ln, bstart):
    lo = max(bstart, ln - 3)
    for k in range(lo, ln):
        prev = _strip_comment_str(lines[k - 1])
        if ARITH_TAUTOLOGY.search(prev):
            continue
        if PRE08_GUARD_SUB.search(prev):
            return True
    return False


def candidates_for(path, cid_prefix, inherited=True, project_root=None):
    text = path.read_text(encoding="utf-8", errors="replace")
    pm = PRAGMA.search(text)
    pragma = pm.group(1) if pm else ""
    pre08 = any(v in pragma for v in ("0.4.", "0.5.", "0.6.", "0.7.")) or not pragma
    has_safemath = bool(re.search(r"\busing\s+SafeMath\b", text))
    lines = text.splitlines()
    decls = declarations(lines)
    consts = _file_constants(lines)
    out = []
    graph_cache = {"done": False, "mods": set(), "funcs": set()}

    def inherited_hit(body, mods):
        if not inherited:
            return False
        if not graph_cache["done"]:
            graph_cache["mods"], graph_cache["funcs"] = inherited_guards(path, project_root)
            graph_cache["done"] = True
        if mods & graph_cache["mods"]:
            return True
        if not graph_cache["funcs"]:
            return False
        for ln in body:
            for name in CALL_NAME.findall(lines[ln - 1]):
                if name in graph_cache["funcs"]:
                    return True
        return False
    for name, hstart, bstart, bend, header, _ in functions(lines):
        if name == "constructor":
            continue
        vis = VIS_RE.search(header)
        vis = vis.group(1) if vis else "internal"
        mods = modifiers_of(header)
        guarded = any(GUARD_MOD.search(m) for m in mods)
        body = list(range(bstart, bend + 1))
        body_text = {ln: lines[ln - 1] for ln in body}
        unchecked_set, asm_set = _block_line_sets(lines, bstart, bend)
        fn_sig = lines[hstart - 1].strip()[:120]
        args = header.split("(", 1)[1].split(")", 1)[0] if "(" in header else ""
        params = set(re.findall(r"[A-Za-z_]\w*", args))

        def add(detector, category, line, why):
            out.append({
                "detector": detector,
                "category": category,
                "line": line,
                "why": why,
                "fn_sig": fn_sig,
            })

        body_inline_guard = any(INLINE_GUARD.search(lines[ln - 1]) for ln in body)
        if vis in ("public", "external") and not guarded and not body_inline_guard:
            write = None
            for ln in body:
                s = lines[ln - 1]
                m = re.search(r"^\s*([\w\.\[\]]+)\s*=\s*([^;]+);", s)
                if m and PRIV_VAR.search(m.group(1)) and ("msg.sender" in m.group(2) or "_owner" in m.group(2)):
                    write = (ln, m.group(1))
                    break
            if write and not inherited_hit(body, mods):
                add("missing-access-control", "access_control", hstart,
                    "external function writes the privileged slot %s at line %d and carries no access modifier" % (write[1], write[0]))

        in_block_comment = False
        for ln in body:
            raw_line = lines[ln - 1]
            stripped = raw_line.strip()
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                continue
            if stripped.startswith("/*") and "*/" not in stripped:
                in_block_comment = True
                continue
            s = raw_line
            if s.strip().startswith(("//", "*", "/*")):
                continue
            code = _strip_comment_str(s)
            if not code.strip():
                continue
            if NARROW.search(s) and "type(" not in s and not BLOCKFIELD.search(s) and unsafe_narrowing(s, params | set(decls) | {name}):
                add("narrowing-cast", "arithmetic", ln, "value narrowed to a smaller integer type")
            if LOWLEVEL.search(s) and not CHECKED.search(s) and "require(" not in s and "if (" not in s:
                add("unchecked-low-level-call", "unchecked_low_level_calls", ln,
                    "low-level call whose success flag is neither captured nor checked")
            m20 = ERC20_STMT.match(s)
            if m20 and not CHECKED_RET.search(s) and looks_erc20(s, m20, decls):
                add("unchecked-erc20-transfer", "unchecked_low_level_calls", ln,
                    "%s() is called as a statement; a token returning false leaves the caller believing the transfer happened" % m20.group(1))
            if re.search(r"\.\s*transfer\s*\(\s*[^,()]+\)\s*;", s):
                add("ether-transfer-2300-gas", "denial_of_service", ln,
                    "ether pushed with transfer(), which forwards only 2300 gas and reverts for contract recipients")
            if RANDOM.search(s):
                add("weak-randomness", "bad_randomness", ln, "randomness derived from a block field")
            m = MEM_ASSIGN.search(s)
            if m:
                var = m.group(2)
                for k in range(ln, min(bend, ln + 4)):
                    if re.search(r"\b%s\.[\w]+\s*=" % re.escape(var), lines[k - 1]):
                        add("memory-copy-writeback", "other", ln,
                            "storage struct copied to memory and mutated; the write never reaches storage")
                        break
            if VERIFY.search(s) and vis in ("public", "external") and not NONCE.search(" ".join(lines[max(0, hstart - 1):bend])):
                add("signature-replay", "access_control", ln,
                    "signature checked without a nonce or one-time marker in the function")
            if EXTCALL.search(s):
                look = lines[ln:min(bend, ln + 6)]
                if any(STATEWRITE.search(w) and "bool" not in w for w in look):
                    add("reentrancy-external-call", "reentrancy", ln,
                        "external call precedes a storage write in the same function")
            # Arithmetic checks (4 patterns):
            # 1) Pre-0.8 unguarded arithmetic (excluding for-headers, SafeMath calls, and guarded subtraction)
            if pre08 and not re.match(r"^\s*for\s*\(", code) and not SAFEMATH_CALL.search(code):
                if ARITH_TAUTOLOGY.search(code):
                    add("unguarded-arithmetic", "arithmetic", ln,
                        "unsigned subtraction compared against >= 0 is always true and can underflow pre-0.8")
                elif ARITH_COMPOUND.search(code):
                    if not ("-=" in code and _guarded_prev_lines(lines, ln, bstart)):
                        add("unguarded-arithmetic", "arithmetic", ln,
                            "compound arithmetic on a pre-0.8 compiler without SafeMath checks")
                else:
                    bm = ARITH_BIN_ASSIGN.search(code)
                    if bm and _has_arith_op(bm.group(1)):
                        if not ("-" in bm.group(1) and "+" not in bm.group(1) and "*" not in bm.group(1)
                                and _guarded_prev_lines(lines, ln, bstart)):
                            add("unguarded-arithmetic", "arithmetic", ln,
                                "arithmetic assignment on a pre-0.8 compiler where overflow/underflow wraps silently")
            # 2) Solidity >=0.8 unchecked { } block arithmetic (trivial ++i/--i loops excluded)
            if (not pre08) and (ln in unchecked_set) and not re.match(r"^\s*for\s*\(", code):
                if (ARITH_COMPOUND.search(code)
                        or _has_arith_op(code)
                        or re.search(r"(?:\+\+|\-\-)[A-Za-z_]\w*|[A-Za-z_]\w*(?:\+\+|\-\-)", code)):
                    add("unchecked-block-arithmetic", "arithmetic", ln,
                        "arithmetic inside an unchecked { } block disables Solidity 0.8+ overflow/underflow checks")
            # 3) Division/modulo by unchecked runtime variable (outside assembly)
            if ln not in asm_set and not re.match(r"^\s*for\s*\(", code):
                for dm in DIV_MOD_OP.finditer(code):
                    den = dm.group(1) or dm.group(2) or ""
                    if not den or den[0].isdigit() or den in consts or UPPER_CONST.match(den) or den == "type":
                        continue
                    if not _has_zero_check(body, lines, ln, den):
                        add("possible-div-by-zero", "arithmetic", ln,
                            "division/modulo by runtime variable %s with no zero-check in this function" % den)
                        break
            if LENCHECK.search(s):
                add("array-length-tautology", "access_control", ln,
                    "array length compared against zero or decremented, which underflows")
            if RANDWEAK.search(s):
                add("weak-randomness", "bad_randomness", ln, "entropy taken from a block field")
            m2 = PARAMLOOP.search(s)
            if m2 and m2.group(1) in params:
                add("param-bounded-loop", "denial_of_service", ln,
                    "loop bound comes from a caller-supplied parameter; gas exhaustion is possible")
    return out


def slice_rows(lines, anchor, before=6, after=8):
    lo = max(1, anchor - before)
    hi = min(len(lines), anchor + after)
    return list(range(lo, hi + 1)), ["%d: %s" % (ln, lines[ln - 1]) for ln in range(lo, hi + 1)]


def build(path, prefix, inherited=True, project_root=None):
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    recs = []
    seen = set()
    for idx, c in enumerate(candidates_for(path, prefix, inherited, project_root), start=1):
        if (c["detector"], c["line"]) in seen:
            continue
        seen.add((c["detector"], c["line"]))
        rng, sl = slice_rows(lines, c["line"])
        lo = rng[0]
        recs.append({
            "cid": "%s-%04d" % (prefix, idx),
            "contract_id": path.stem,
            "file": path.name,
            "detector": c["detector"],
            "category": c["category"],
            "lines": [c["line"], c["line"]],
            "impact": "Medium",
            "confidence": "Medium",
            "tool_text": "Pattern recall (%s): %s" % (c["detector"], c["why"]),
            "fn_sig": c["fn_sig"],
            "slice_lines": [lo, lo + len(sl) - 1],
            "slice": sl,
        })
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="+")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    paths = []
    for t in args.target:
        p = Path(t)
        paths.extend(sorted(p.rglob("*.sol")) if p.is_dir() else [p])
    rows = []
    for p in paths:
        tag = "rec-" + re.sub(r"[^a-z0-9]", "", p.stem.lower())[:12]
        rows.extend(build(p, tag))
    Path(args.out).write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    by_det = {}
    for r in rows:
        by_det[r["detector"]] = by_det.get(r["detector"], 0) + 1
    print("files %d candidates %d" % (len(paths), len(rows)))
    print(json.dumps(by_det, ensure_ascii=False))


if __name__ == "__main__":
    main()
