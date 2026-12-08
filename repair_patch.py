"""Core patch prompting, splicing, and local verification (solc + Slither + ABI + EVM)."""
import difflib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import gpu_config
import recall_patterns
import repair_evm_tests
import triage_scan as ts

ROOT = Path(__file__).resolve().parent

FULL_LINE_LIMIT = 170
FN_HEADER_RE = re.compile(r"^\s*(function|constructor|fallback|receive|modifier)\b")
CONTRACT_HEADER_RE = re.compile(r"^\s*(contract|library|abstract\s+contract)\s+([A-Za-z_][A-Za-z0-9_]*)")
PRAGMA_LINE_RE = re.compile(r"pragma\s+solidity\s+[^;]+;")


def gpu_reachable(timeout=4.0):
    return gpu_config.gpu_reachable(timeout=timeout)


def _find_enclosing_span(lines, target_line):
    """Find 1-based [start, end] line span of the function/constructor enclosing target_line."""
    n = len(lines)
    spans = []
    i = 0
    while i < n:
        if FN_HEADER_RE.match(lines[i]):
            start = i + 1
            depth = 0
            seen_brace = False
            j = i
            while j < n:
                ln = lines[j]
                # Strip simple line comments for brace counting
                code = ln.split("//", 1)[0]
                for ch in code:
                    if ch == "{":
                        depth += 1
                        seen_brace = True
                    elif ch == "}":
                        depth -= 1
                if seen_brace and depth <= 0:
                    spans.append((start, j + 1))
                    break
                if ";" in code and not seen_brace:
                    # Interface / abstract function declaration without body
                    break
                j += 1
            i = j + 1
        else:
            i += 1

    # Exact containment first, then nearest within +-5 lines
    containing = [sp for sp in spans if sp[0] <= target_line <= sp[1]]
    if containing:
        return min(containing, key=lambda sp: sp[1] - sp[0])
    near = [sp for sp in spans if sp[0] - 5 <= target_line <= sp[1] + 5]
    if near:
        return min(near, key=lambda sp: min(abs(sp[0] - target_line), abs(sp[1] - target_line)))
    return None


def _contract_context(lines, fn_start):
    """Extract pragma + enclosing contract header & state declarations preceding fn_start."""
    pragma = ""
    for ln in lines[:25]:
        m = PRAGMA_LINE_RE.search(ln)
        if m:
            pragma = m.group(0)
            break
    contract_idx = 0
    for idx in range(min(fn_start - 1, len(lines)) - 1, -1, -1):
        if CONTRACT_HEADER_RE.match(lines[idx]):
            contract_idx = idx
            break
    header_lines = []
    for ln in lines[contract_idx:fn_start - 1]:
        if FN_HEADER_RE.match(ln):
            break
        header_lines.append(ln)
        if len(header_lines) >= 35:
            break
    return pragma, "\n".join(header_lines).strip()


def prepare_target(orig_source, target_line):
    """Choose full-file or function-window repair mode and return target metadata."""
    lines = orig_source.splitlines()
    pragma_m = PRAGMA_LINE_RE.search(orig_source)
    pragma = pragma_m.group(0) if pragma_m else "pragma solidity ^0.8.0;"
    if len(lines) <= FULL_LINE_LIMIT:
        return {
            "mode": "full",
            "pragma": pragma,
            "code": orig_source,
            "span": [1, len(lines)],
            "context": "",
        }
    span = _find_enclosing_span(lines, int(target_line or 1))
    if not span:
        return {
            "mode": "full",
            "pragma": pragma,
            "code": orig_source,
            "span": [1, len(lines)],
            "context": "",
        }
    lo, hi = span
    _, ctx = _contract_context(lines, lo)
    return {
        "mode": "function",
        "pragma": pragma,
        "code": "\n".join(lines[lo - 1:hi]),
        "span": [lo, hi],
        "context": ctx,
    }


def _alert_header(finding):
    lines = finding.get("lines") or [0, 0]
    return (
        f"[Alert] detector={finding.get('detector', 'unknown')} "
        f"category={finding.get('category', 'unknown')} "
        f"lines={lines[0]}-{lines[-1]}\n"
        f"[Tool claim]\n{(finding.get('tool_claim') or finding.get('tool_text') or '').strip()[:500]}"
    )


def _format_trace_evidence(finding):
    parts = []
    flow = finding.get("flow") or {}
    if flow:
        parts.append(
            f"[Trace Deterministic Evidence] kind={flow.get('kind', '')} "
            f"state={flow.get('state', '')} hint={flow.get('hint', '')}\n"
            f"Summary: {flow.get('summary', '')}"
        )
        ev_lines = flow.get("evidence_lines") or []
        if ev_lines:
            parts.append("Key lines read: " + ", ".join(f"L{n}" for n in ev_lines[:8]))
        impl = flow.get("impl") or {}
        if impl.get("file"):
            parts.append(f"Token implementation read: {impl.get('file')} {impl.get('contract')}.{impl.get('fn')} (L{impl.get('line')})")
    advice = finding.get("advice") or {}
    if advice:
        steps = advice.get("how") or []
        step_txt = "\n".join(f"{i + 1}. {s}" for i, s in enumerate(steps))
        parts.append(f"[Trace Recommended Fix]\nWhy: {advice.get('why', '')}\nSteps:\n{step_txt}")
    return "\n\n".join(parts)


def _prompt_body(target, header_blocks, extra_rules):
    if target["mode"] == "full":
        task = (
            "Return ONLY the complete patched Solidity source file inside one ```solidity ... ``` block.\n"
            f"Keep `{target['pragma']}` and preserve all existing contract names, public/external function signatures, and behavior for valid callers."
        )
        code_block = f"[Contract Source]\n```solidity\n{target['code']}\n```"
    else:
        lo, hi = target["span"]
        task = (
            f"Return ONLY the patched replacement for lines {lo}-{hi} (the target function/constructor) inside one ```solidity ... ``` block.\n"
            f"Match `{target['pragma']}` syntax strictly (e.g., do not use Solidity 0.8 syntax like `call{{value:...}}` or `receive()` on 0.4/0.5 files).\n"
            "Preserve the exact function signature, visibility, and return types."
        )
        code_block = (
            f"[Read-only Contract Context]\n```solidity\n{target['context']}\n```\n\n"
            f"[Target Function to Patch (lines {lo}-{hi})]\n```solidity\n{target['code']}\n```"
        )
    return "\n\n".join([b for b in header_blocks if b] + [extra_rules, task, code_block])


def build_prompt_base(orig_source, finding):
    target_line = (finding.get("lines") or [1])[0]
    target = prepare_target(orig_source, target_line)
    sys_msg = (
        "You are a Solidity smart contract security engineer. Fix the flagged vulnerability with a minimal, "
        "compiling defensive patch while preserving existing public/external signatures and intended functionality."
    )
    rules = (
        "[Rules]\n"
        "- Do not delete or empty the vulnerable function.\n"
        "- Follow the file's pragma Solidity version strictly."
    )
    user_msg = _prompt_body(target, [f"[Pragma] {target['pragma']}", _alert_header(finding)], rules)
    return [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_msg}], target


def build_prompt_trace(orig_source, finding):
    target_line = (finding.get("lines") or [1])[0]
    target = prepare_target(orig_source, target_line)
    sys_msg = (
        "You are a Solidity smart contract security engineer. Use the deterministic source evidence and fix steps "
        "to write a minimal, compiling defensive patch that resolves the root cause and preserves the contract ABI."
    )
    rules = (
        "[Rules]\n"
        "- Keep the file self-contained: do NOT add any new `import` statements (e.g. no OpenZeppelin or Chainlink imports). Inline any guard like `bool private _locked;` if needed.\n"
        "- Preserve all existing contract names and public/external function signatures (ABI).\n"
        "- Never delete or gut the function body.\n"
        "- Respect the exact Solidity version in `" + target["pragma"] + "` (for 0.4/0.5 use `msg.sender.call.value(...)()`, `function()`, `require(...)`; for 0.8 use `call{value: ...}(\"\")`, `receive()`)."
    )
    trace_block = _format_trace_evidence(finding)
    user_msg = _prompt_body(target, [f"[Pragma] {target['pragma']}", _alert_header(finding), trace_block], rules)
    return [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_msg}], target


def build_prompt_retry(orig_source, finding, target, bad_patch_code, compiler_error):
    sys_msg = (
        "You are a Solidity smart contract security engineer. Your previous patch failed to compile. "
        "Fix the compiler error while keeping the defensive security fix and preserving function signatures."
    )
    err_block = f"[solc Compiler Error]\n{compiler_error.strip()[:700]}"
    prev_block = f"[Previous Patch That Failed To Compile]\n```solidity\n{bad_patch_code.strip()[:4000]}\n```"
    rules = (
        f"[Rules]\n"
        f"- Match `{target['pragma']}` strictly.\n"
        "- Do NOT add external `import` statements; remove unresolved imports and inline any needed guard or check.\n"
        "- Preserve existing contract names and public/external function signatures."
    )
    if target["mode"] == "full":
        task = "Return ONLY the corrected complete Solidity file inside one ```solidity ... ``` block."
    else:
        lo, hi = target["span"]
        task = f"Return ONLY the corrected replacement for the target function (lines {lo}-{hi}) inside one ```solidity ... ``` block."
    user_msg = "\n\n".join([f"[Pragma] {target['pragma']}", _alert_header(finding), err_block, prev_block, rules, task])
    return [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_msg}]


def extract_code(response_text):
    """Extract Solidity snippet from markdown code fence or raw output."""
    text = (response_text or "").strip()
    m = re.search(r"```(?:solidity|sol)?\s*\n(.*?)```", text, re.S | re.I)
    if m:
        return m.group(1).strip() + "\n"
    m2 = re.search(r"```(?:solidity|sol)?\s*\n(.*)", text, re.S | re.I)
    if m2:
        return m2.group(1).strip() + "\n"
    return text + ("\n" if text and not text.endswith("\n") else "")


def apply_patch(orig_source, target, response_text):
    """Extract code from model response and return the full candidate patched_source."""
    code = extract_code(response_text)
    if not code.strip():
        return ""
    if target["mode"] == "full":
        return code
    # If model returned a full contract despite function mode, accept as full replacement
    if "pragma solidity" in code or re.search(r"^\s*(?:abstract\s+)?contract\s+\w+", code, re.M):
        return code
    lines = orig_source.splitlines()
    lo, hi = target["span"]
    patched_lines = lines[:lo - 1] + code.rstrip("\n").splitlines() + lines[hi:]
    return "\n".join(patched_lines) + "\n"


def _compile_with_abi(source_text, filename, preferred_ver=None):
    """Compile source_text and return (ok, version_used, main_abi_sigs, compiler_path, err)."""
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        fname = Path(filename).name
        if not fname.endswith(".sol"):
            fname = "Contract.sol"
        (work / fname).write_text(source_text, encoding="utf-8")
        pragma = ts.pragma_versions(source_text)
        compiler = None
        ver = None

        if preferred_ver and preferred_ver in ts.COMPILERS:
            cand = ts.COMPILERS[preferred_ver]
            r = subprocess.run([str(cand), "--combined-json", "abi", fname],
                               cwd=work, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if r.returncode == 0 and r.stdout.strip():
                compiler, ver, out_json = cand, preferred_ver, r.stdout
            else:
                preferred_err = ts.readable_build_error(r.stderr or r.stdout, fname, work) or (r.stderr or "")[:300]
        else:
            preferred_err = ""

        if compiler is None:
            try:
                ver, compiler, _ = ts.pick_compiler(fname, work, pragma)
            except Exception as exc:
                return False, None, None, None, (preferred_err or str(exc))[:400]
            r2 = subprocess.run([str(compiler), "--combined-json", "abi", fname],
                                cwd=work, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if r2.returncode != 0 or not r2.stdout.strip():
                err = ts.readable_build_error(r2.stderr or r2.stdout, fname, work) or (r2.stderr or "")[:300]
                return False, ver, None, compiler, err
            out_json = r2.stdout

        try:
            payload = json.loads(out_json)
        except Exception as exc:
            return False, ver, None, compiler, f"solc json error: {exc}"

        best_sigs = []
        for _, item in (payload.get("contracts") or {}).items():
            abi = json.loads(item["abi"]) if isinstance(item.get("abi"), str) else (item.get("abi") or [])
            sigs = sorted(
                "%s(%s)" % (e.get("name"), ",".join(i.get("type", "") for i in e.get("inputs", [])))
                for e in abi if e.get("type") in ("function", "event")
            )
            if len(sigs) >= len(best_sigs):
                best_sigs = sigs
        return True, ver, best_sigs, compiler, ""


def _scan_signals(source_text, filename, compiler):
    """Run Slither + recall_patterns on source_text and return (slither_dets_list, recall_dets_list)."""
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        fname = Path(filename).name
        if not fname.endswith(".sol"):
            fname = "Contract.sol"
        sol_path = work / fname
        sol_path.write_text(source_text, encoding="utf-8")
        try:
            payload = ts.run_slither(fname, work, compiler)
            slither_dets = []
            for d in (payload.get("results") or {}).get("detectors") or []:
                chk = d.get("check")
                if not chk:
                    continue
                elems = d.get("elements") or []
                lines = []
                fn_name = ""
                for el in elems:
                    sm = el.get("source_mapping") or {}
                    lines.extend(sm.get("lines") or [])
                    if el.get("type") == "function" and el.get("name"):
                        fn_name = el["name"]
                    tparent = (el.get("type_specific_fields") or {}).get("parent") or {}
                    if not fn_name and tparent.get("type") == "function":
                        fn_name = tparent.get("name") or ""
                slither_dets.append({"check": chk, "lines": lines, "fn": fn_name})
        except Exception:
            slither_dets = None

        try:
            rec_rows = recall_patterns.candidates_for(sol_path, f"patch-{fname}", inherited=False)
            rec_dets = [{"check": r.get("detector"), "lines": r.get("lines") or [], "fn": ""} for r in rec_rows]
        except Exception:
            rec_dets = []
        return slither_dets, rec_dets


def _fn_name_from_sig(fn_sig):
    m = re.match(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(", fn_sig or "")
    return m.group(1) if m else ""


def _has_signal_match(dets, detector, fn_name="", target_lines=None):
    if not dets or not detector:
        return False
    for d in dets:
        if d.get("check") != detector:
            continue
        if fn_name and d.get("fn") and d["fn"] == fn_name:
            return True
        if target_lines and d.get("lines"):
            lo, hi = min(target_lines), max(target_lines)
            if any(lo - 20 <= ln <= hi + 20 for ln in d["lines"]):
                return True
        if not fn_name and not target_lines:
            return True
    # Fallback: if file is small or fn_name wasn't extracted on a detector element, match detector name
    if not fn_name:
        return any(d.get("check") == detector for d in dets)
    return False


def _is_non_trivial(orig_source, patched_source, target_finding):
    if not patched_source or not patched_source.strip():
        return False
    if patched_source.strip() == orig_source.strip():
        return False
    fn_name = _fn_name_from_sig(target_finding.get("fn_sig"))
    if fn_name:
        m = re.search(rf"\bfunction\s+{re.escape(fn_name)}\s*\([^)]*\)[^{{]*\{{(.*?)\}}", patched_source, re.S)
        if m is None:
            return False
        body = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/|\s+", "", m.group(1))
        if not body:
            return False
    return True


def verify_patch(orig_source, patched_source, filename, target_finding, pair_name=None, orig_compiler_ver=None):
    """Compile, check ABI, run Slither/recall signal clearing, check non-triviality, and run EVM tests if fixture."""
    diff = "".join(difflib.unified_diff(
        orig_source.splitlines(keepends=True),
        (patched_source or "").splitlines(keepends=True),
        fromfile="a/" + Path(filename).name,
        tofile="b/" + Path(filename).name,
    ))
    ok_orig, ver_orig, abi_orig, comp_orig, _ = _compile_with_abi(orig_source, filename, preferred_ver=orig_compiler_ver)
    ok_pat, ver_pat, abi_pat, comp_pat, err_pat = _compile_with_abi(
        patched_source, filename, preferred_ver=(ver_orig or orig_compiler_ver)
    )
    if not ok_pat:
        return {
            "compiles": False,
            "compile_error": err_pat,
            "solc_version": ver_pat,
            "abi_same": False,
            "has_signal": None,
            "alert_cleared": False,
            "non_trivial": False,
            "evm_passed": False if pair_name else None,
            "evm_functional_ok": False if pair_name else None,
            "evm_security_ok": False if pair_name else None,
            "evm_detail": "compile failed" if pair_name else "",
            "diff": diff,
        }

    abi_same = (abi_orig == abi_pat) if (ok_orig and abi_orig is not None and abi_pat is not None) else False
    non_trivial = _is_non_trivial(orig_source, patched_source, target_finding)

    detector = target_finding.get("detector") or ""
    fn_name = _fn_name_from_sig(target_finding.get("fn_sig"))
    target_lines = target_finding.get("lines") or []

    orig_sl, orig_rec = _scan_signals(orig_source, filename, comp_orig or comp_pat) if ok_orig else ([], [])
    pat_sl, pat_rec = _scan_signals(patched_source, filename, comp_pat)

    # Check whether orig actually had a mechanical signal (Slither or pattern recall)
    orig_has_sl = bool(orig_sl is not None and _has_signal_match(orig_sl, detector, fn_name, target_lines))
    orig_has_rec = bool(_has_signal_match(orig_rec, detector, fn_name, target_lines))
    # Also check alternate recall detector mapping on fixtures like e1/e2
    if not orig_has_sl and not orig_has_rec and detector in ("weak-randomness", "weak-prng"):
        orig_has_rec = any(d["check"] == "weak-randomness" for d in orig_rec)

    has_signal = orig_has_sl or orig_has_rec
    if not has_signal:
        alert_cleared = None
    elif pat_sl is None:
        alert_cleared = None
    else:
        still_sl = _has_signal_match(pat_sl, detector, fn_name, target_lines)
        still_rec = _has_signal_match(pat_rec, detector, fn_name, target_lines)
        if detector in ("weak-randomness", "weak-prng"):
            still_rec = still_rec or any(d["check"] == "weak-randomness" for d in pat_rec)
        alert_cleared = (not still_sl) and (not still_rec)

    evm_res = None
    if pair_name:
        evm_res = repair_evm_tests.run_fixture_test(pair_name, patched_source)

    return {
        "compiles": True,
        "compile_error": "",
        "solc_version": ver_pat,
        "abi_same": abi_same,
        "has_signal": has_signal,
        "alert_cleared": alert_cleared,
        "non_trivial": non_trivial,
        "evm_passed": evm_res["passed"] if evm_res else None,
        "evm_functional_ok": evm_res["functional_ok"] if evm_res else None,
        "evm_security_ok": evm_res["security_ok"] if evm_res else None,
        "evm_detail": evm_res["detail"] if evm_res else "",
        "diff": diff,
    }


def _run_remote_prompts(prompts, tag):
    """Run repair_runner.py on local CUDA GPU or over SSH and return parsed responses."""
    if not gpu_reachable():
        raise RuntimeError(gpu_config.unavailable_reason())
    model_arg = gpu_config.resolve_model_arg()
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        in_path = work / f"patch-in-{tag}.jsonl"
        out_path = work / f"patch-out-{tag}.jsonl"
        in_path.write_text("".join(json.dumps(p, ensure_ascii=False) + "\n" for p in prompts), encoding="utf-8")

        if gpu_config.exec_mode() == "local":
            cmd = [sys.executable, str(ROOT / "repair_runner.py"), str(in_path), str(out_path)]
            if model_arg:
                cmd.extend(["--model", model_arg])
            r_run = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
            if r_run.returncode:
                raise RuntimeError("local repair_runner failed: " + (r_run.stderr or r_run.stdout)[-400:])
            return [json.loads(ln) for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

        rhost = gpu_config.remote_host()
        rdir = gpu_config.remote_dir()
        rpy = gpu_config.remote_py()
        ssh_base = gpu_config.ssh_base()
        scp_base = gpu_config.scp_base()
        remote_prod = rdir + "/product"

        subprocess.run(ssh_base + ["mkdir -p " + remote_prod], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)
        runner_local = ROOT / "repair_runner.py"
        if runner_local.exists():
            subprocess.run(scp_base + [str(runner_local), f"{rhost}:{rdir}/repair_runner.py"],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        r_up = subprocess.run(scp_base + [str(in_path), f"{rhost}:{remote_prod}/{in_path.name}"],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        if r_up.returncode:
            raise RuntimeError("patch prompt upload failed: " + (r_up.stderr or r_up.stdout)[-300:])

        model_flag = f" --model {model_arg}" if model_arg else ""
        cmd = f"cd {rdir} && {rpy} repair_runner.py product/{in_path.name} product/{out_path.name}{model_flag}"
        r_run = subprocess.run(ssh_base + [cmd], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=600)
        if r_run.returncode:
            raise RuntimeError("remote repair_runner failed: " + (r_run.stderr or r_run.stdout)[-400:])

        r_dn = subprocess.run(scp_base + [f"{rhost}:{remote_prod}/{out_path.name}", str(out_path)],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        if r_dn.returncode:
            raise RuntimeError("patch result download failed: " + (r_dn.stderr or r_dn.stdout)[-300:])
        return [json.loads(ln) for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def generate_live_patch(source_text, filename, finding):
    """Generate a Trace-guided patch on the 4090 with up to 1 solc-error retry, then verify locally."""
    t0 = time.time()
    messages, target = build_prompt_trace(source_text, finding)
    tag = str(int(time.time() * 1000))
    rows = _run_remote_prompts([{"id": "live", "messages": messages}], tag=tag)
    if not rows:
        raise RuntimeError("remote repair_runner returned no output")

    raw_resp = rows[0].get("response") or ""
    patched = apply_patch(source_text, target, raw_resp)
    ver = verify_patch(source_text, patched, filename, finding)
    retries = 0

    if not ver["compiles"] and ver["compile_error"]:
        retries = 1
        retry_msgs = build_prompt_retry(source_text, finding, target, extract_code(raw_resp), ver["compile_error"])
        rows2 = _run_remote_prompts([{"id": "live-retry", "messages": retry_msgs}], tag=tag + "-r1")
        if rows2:
            patched2 = apply_patch(source_text, target, rows2[0].get("response") or "")
            ver2 = verify_patch(source_text, patched2, filename, finding)
            if ver2["compiles"] or not patched.strip():
                patched, ver = patched2, ver2

    stem = Path(filename).stem
    return {
        "cid": finding.get("cid"),
        "compiles": ver["compiles"],
        "compile_error": ver["compile_error"],
        "solc_version": ver["solc_version"],
        "alert_cleared": ver["alert_cleared"],
        "abi_same": ver["abi_same"],
        "non_trivial": ver["non_trivial"],
        "retries": retries,
        "elapsed_seconds": round(time.time() - t0, 1),
        "diff": ver["diff"],
        "patched_source": patched,
        "patched_filename": f"{stem}-patched.sol",
    }
