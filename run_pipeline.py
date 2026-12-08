"""Product pipeline: one .sol file -> Slither candidates -> model triage -> merged JSON.

    python run_pipeline.py demo\\examples\\CompletionRate.sol --out results/product-v1/out

Steps: local Slither scan (triage_scan), remote triage (triage_runner on the 4090),
advice assembly (triage_advice), merged report (worth_fixing / suspect_false_positive).
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import gpu_config
import project_intake
import recall_patterns
import triage_evidence
import triage_scan
from triage_advice import advice_for
import triage_flow
from triage_checks import checks_for, effective_verdict

ROOT = Path(__file__).resolve().parent
ADAPTER = gpu_config.default_adapter()

CATEGORIES = ["access_control", "arithmetic", "bad_randomness", "reentrancy",
              "time_manipulation", "unchecked_low_level_calls"]


def run(cmd, timeout):
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=timeout, encoding="utf-8", errors="replace")
    return proc.returncode, proc.stdout, proc.stderr


def slither_version():
    rc, out, _ = run([str(triage_scan.SLITHER), "--version"], 60)
    return out.strip().splitlines()[0] if rc == 0 and out.strip() else "unknown"


def gpu_reachable(timeout=4.0):
    return gpu_config.gpu_reachable(timeout=timeout)


def remote_triage(local_in, local_out, adapter, batch):
    if not gpu_reachable():
        raise RuntimeError(gpu_config.unavailable_reason())

    model_arg = gpu_config.resolve_model_arg()
    if gpu_config.exec_mode() == "local":
        resolved_adapter = gpu_config.resolve_local_adapter(adapter)
        cmd = [
            sys.executable, str(ROOT / "triage_runner.py"),
            str(local_in), str(local_out),
            "--adapter", str(resolved_adapter),
            "--batch", str(batch), "--constrain",
        ]
        if model_arg:
            cmd.extend(["--model", model_arg])
        rc, out, err = run(cmd, 1200)
        if rc:
            raise RuntimeError("local triage failed: " + (err or out)[-400:])
        return

    rhost = gpu_config.remote_host()
    rdir = gpu_config.remote_dir()
    rpy = gpu_config.remote_py()
    ssh_base = gpu_config.ssh_base()
    scp_base = gpu_config.scp_base()
    remote_prod = rdir + "/product"
    run(ssh_base + ["mkdir -p " + remote_prod], 90)
    runner_local = ROOT / "triage_runner.py"
    if runner_local.exists():
        run(scp_base + [str(runner_local), "%s:%s/triage_runner.py" % (rhost, rdir)], 120)
    rc, out, err = run(scp_base + [str(local_in), "%s:%s/%s" % (rhost, remote_prod, local_in.name)], 240)
    if rc:
        raise RuntimeError("candidate upload failed: " + (err or out)[-300:])
    model_flag = (" --model %s" % model_arg) if model_arg else ""
    cmd = ("cd %s && %s triage_runner.py product/%s product/%s --adapter %s --batch %d --constrain%s"
           % (rdir, rpy, local_in.name, local_out.name, adapter, batch, model_flag))
    rc, out, err = run(ssh_base + [cmd], 1200)
    if rc:
        raise RuntimeError("remote triage failed: " + (err or out)[-400:])
    rc, out, err = run(scp_base + ["%s:%s/%s" % (rhost, remote_prod, local_out.name), str(local_out)], 240)
    if rc:
        raise RuntimeError("result download failed: " + (err or out)[-300:])


def load_jsonl(path):
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def snippet(row, source_lines):
    lo, hi = row["slice_lines"]
    return [{"n": n, "text": source_lines[n - 1] if 0 < n <= len(source_lines) else ""}
            for n in range(lo, hi + 1)]


def recall_rows(path, prefix):
    """Pattern recall: propose sites Slither does not cover, in triage-candidate shape."""
    try:
        return recall_patterns.build(path, prefix)
    except Exception:
        return []


def _flow(cand, src_lines, path=None, project_root=None):
    flow = triage_flow.evidence(cand["detector"], cand["lines"], cand.get("fn_sig") or "", src_lines,
                                path=path, project_root=project_root)
    if flow:
        flow["summary_zh"] = triage_flow.summary_zh(flow)
    return flow


def finding_for(row, hit, source_lines, path=None, project_root=None):
    """One report finding for one candidate row, judged against that row's own source file."""
    parsed = hit.get("parsed") or {}
    verdict = parsed.get("verdict") or "unparsed"
    snippet_rows = snippet(row, source_lines)
    fn_sig = row.get("fn_sig") or ""
    checks = checks_for(row["detector"], row["lines"], snippet_rows, verdict, source_lines, fn_sig,
                        path=path, project_root=project_root)
    effective = effective_verdict(checks, verdict)
    flow = triage_flow.evidence(row["detector"], row["lines"], fn_sig, source_lines,
                               path=path, project_root=project_root)
    if flow:
        flow["summary_zh"] = triage_flow.summary_zh(flow)
    model = {
        "verdict": verdict,
        "effective_verdict": effective,
        "checks": checks,
        "category": parsed.get("category") or row["category"],
        "evidence_line": parsed.get("evidence_line"),
        "evidence_quote": parsed.get("evidence_quote") or "",
        "reason": parsed.get("reason") or "",
        "raw_ok": bool(parsed),
    }
    advice = advice_for(row["detector"], row["category"], effective, model["reason"], row["lines"], flow)
    evidence = triage_evidence.nearest("\n".join(s["text"] for s in snippet_rows),
                                       row["detector"], row["category"])
    finding = {
        "cid": row["cid"],
        "detector": row["detector"],
        "category": row["category"],
        "lines": row["lines"],
        "impact": row["impact"],
        "confidence": row["confidence"],
        "tool_claim": (row.get("tool_text") or "").strip(),
        "fn_sig": row.get("fn_sig") or "",
        "model": model,
        "advice": advice,
        "evidence": evidence,
        "knowledge": triage_evidence.knowledge(row["detector"], row["category"]),
        "flow": flow,
        "snippet": snippet_rows,
    }
    return finding, effective


def build_report(path, rows, triage_rows, source_lines, tools, out_path, elapsed,
                 discoveries=None, recall=None):
    """One report for one file: Slither alerts and pattern-recall sites judged the same way."""
    source = "\n".join(source_lines)
    triage = {row["cid"]: row for row in triage_rows}
    findings, worth, suspect, context, overridden, unjudged = [], [], [], [], [], []
    judged_rows = [(row, "slither") for row in rows]
    judged_rows += [(row, "pattern_recall") for row in (recall or [])]
    for row, origin in judged_rows:
        finding, effective = finding_for(row, triage.get(row["cid"], {}), source_lines, path=path)
        finding["source"] = origin
        finding["source_file"] = path.name
        verdict = finding["model"]["verdict"]
        findings.append(finding)
        bucket = {"confirmed": worth, "likely": context, "insufficient": suspect}.get(effective)
        if bucket is None:
            unjudged.append(row["cid"])
        else:
            bucket.append(row["cid"])
        if effective != verdict:
            overridden.append(row["cid"])

    seen = {row["category"] for row in rows}
    uncovered = [c for c in CATEGORIES if c not in seen]
    pragma = triage_scan.pragma_versions(source) if hasattr(triage_scan, "pragma_versions") else ""
    build_error = tools.get("build_error") or ""
    report = {
        "contract": {
            "file": path.name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "lines": len(source_lines),
            "pragma": pragma,
            "solc": tools.get("solc"),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "elapsed_seconds": round(elapsed, 1),
            "files": [{"path": path.name, "status": "failed" if build_error else "ok",
                       "error": build_error, "lines": len(source_lines),
                       "pragma": pragma, "solc": tools.get("solc")}],
        },
        "tools": {"slither": {"status": "ok" if rows else "empty", "version": tools.get("slither_version"),
                              "raw_detectors": tools.get("raw_detectors"), "alerts": len(rows),
                              "skipped": tools.get("skipped")}},
        "model": {
            "triage_adapter": tools.get("adapter"),
            "triage_status": tools.get("triage_status", "unknown"),
            "triage_note": tools.get("triage_note", ""),
            "discoveries_adapter": tools.get("discoveries_adapter"),
            "discoveries_status": tools.get("discoveries_status", "not_available"),
            "discoveries_note": tools.get("discoveries_note", ""),
            "discoveries_suppressed": tools.get("discoveries_suppressed", 0),
            "discoveries": discoveries or [],
        },
        "findings": findings,
        "merged": {
            "worth_fixing": worth,
            "needs_context": context,
            "suspect_false_positive": suspect,
            "tool_missed": [],
            "overridden_by_checks": overridden,
            "counts": {"confirmed": len(worth), "likely": len(context),
                       "insufficient": len(suspect), "overridden": len(overridden),
                       "unjudged": len(unjudged), "total": len(findings)},
        },
        "coverage": {
            "tool_categories": sorted(seen),
            "recall_categories": sorted({row["category"] for row in (recall or [])}),
            "categories_with_no_tool_alert": uncovered,
            "note": "Slither has no built-in integer-overflow detector; Trace supplements arithmetic coverage "
                    "with local static patterns (unguarded pre-0.8, unchecked blocks, narrowing casts, "
                    "unchecked div-by-zero) plus the arithmetic_safety evidence card.",
        },
        "files": {"candidates": str(tools.get("candidates")), "triage_run": str(tools.get("triage"))},
        "report": str(out_path),
    }
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def project_lines(root, rels):
    """Source lines per project file, so every snippet is read from its own file."""
    out = {}
    for rel in rels:
        try:
            out[rel] = (Path(root) / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            out[rel] = []
    return out


def project_recall(root, rels, rows, no_discover=False):
    """Pattern recall inside every project file, minus sites Slither already alerts.

    Text-only rules do not need a successful build, so files Slither could not compile
    (or that the target cap skipped) still contribute candidates.
    """
    recall, suppressed = [], []
    if no_discover:
        return recall, suppressed
    covered_by = {}
    for row in rows:
        covered_by.setdefault(row.get("source_path"), []).append((row["lines"][0], row["lines"][1]))
    ordered = list(dict.fromkeys([row.get("source_path") for row in rows if row.get("source_path")]
                                 + [str(rel).replace("\\", "/") for rel in rels]))
    for rel in ordered:
        stem = "".join(ch for ch in Path(rel).stem.lower() if ch.isalnum())[:12]
        prefix = "rec-%s-%s" % (stem, hashlib.sha1(rel.encode("utf-8")).hexdigest()[:4])
        covered = covered_by.get(rel, [])
        for cand in recall_rows(Path(root) / rel, prefix):
            cand["source_path"] = rel
            if any(lo - 3 <= cand["lines"][0] <= hi + 3 for lo, hi in covered):
                suppressed.append(cand)
            else:
                recall.append(cand)
    return recall, suppressed


def project_discoveries(recall, triage_rows, lines_by_file, root=None):
    """Recall sites the judge kept, each carrying the file it came from."""
    judged = {row["cid"]: row for row in triage_rows}
    discoveries, kept = [], 0
    for cand in recall:
        parsed = (judged.get(cand["cid"], {}).get("parsed") or {})
        lines = lines_by_file.get(cand.get("source_path"), [])
        verdict = parsed.get("verdict") or "unparsed"
        snippet_rows = snippet(cand, lines)
        rel_file = os.path.join(str(root), cand.get("source_path")) if root else None
        checks = checks_for(cand["detector"], cand["lines"], snippet_rows, verdict, lines,
                            cand.get("fn_sig") or "", path=rel_file, project_root=root)
        effective = effective_verdict(checks, verdict)
        if effective not in ("confirmed", "likely"):
            continue
        kept += 1
        line = cand["lines"][0]
        lo, hi = max(1, line - 4), min(len(lines), line + 4)
        discoveries.append({
            "category": parsed.get("category") or cand["category"],
            "detector": cand["detector"],
            "source_file": cand.get("source_path") or "",
            "line": line,
            "verdict": effective,
            "quote": parsed.get("evidence_quote") or (lines[line - 1].strip() if 0 < line <= len(lines) else ""),
            "reason": parsed.get("reason") or cand.get("tool_text", ""),
            "checks": checks,
            "flow": _flow(cand, lines, path=rel_file, project_root=root),
            "snippet": [{"n": n, "text": lines[n - 1]} for n in range(lo, hi + 1)],
            "source": "pattern_recall+judge",
        })
    return discoveries, kept


def build_project_report(rows, triage_rows, lines_by_file, tools, out_path, elapsed,
                         name, discoveries=None, recall=None, root=None):
    """One report for many files: each finding names its file, merged.by_file aggregates."""
    triage = {row["cid"]: row for row in triage_rows}
    findings, worth, suspect, context, overridden, unjudged = [], [], [], [], [], []
    judged_rows = [(row, "slither") for row in rows]
    judged_rows += [(row, "pattern_recall") for row in (recall or [])]
    for row, origin in judged_rows:
        rel = row.get("source_path") or ""
        row_file = os.path.join(str(root), rel) if (root and rel) else None
        finding, effective = finding_for(row, triage.get(row["cid"], {}), lines_by_file.get(rel, []),
                                         path=row_file, project_root=root)
        finding["source"] = origin
        finding["source_file"] = rel
        findings.append(finding)
        bucket = {"confirmed": worth, "likely": context, "insufficient": suspect}.get(effective)
        if bucket is None:
            unjudged.append(row["cid"])
        else:
            bucket.append(row["cid"])
        if effective != finding["model"]["verdict"]:
            overridden.append(row["cid"])

    by_file = {}
    for finding in findings:
        rel = finding["source_file"]
        stats = by_file.setdefault(rel, {"findings": 0, "detectors": [],
                                         "counts": {"confirmed": 0, "likely": 0, "insufficient": 0,
                                                    "overridden": 0, "unjudged": 0}})
        stats["findings"] += 1
        if finding["detector"] not in stats["detectors"]:
            stats["detectors"].append(finding["detector"])
        effective = finding["model"]["effective_verdict"]
        stats["counts"].get(effective, stats["counts"]["unjudged"])
        if effective in ("confirmed", "likely", "insufficient"):
            stats["counts"][effective] += 1
        else:
            stats["counts"]["unjudged"] += 1
        if effective != finding["model"]["verdict"]:
            stats["counts"]["overridden"] += 1

    files = tools.get("files") or []
    scanned = [record for record in files if record.get("status") == "ok"]
    solc_used = sorted({record["solc"] for record in scanned if record.get("solc")})
    solc_tried = sorted({version for record in files for version in (record.get("solc_tried") or [])})
    seen = {row["category"] for row in rows}
    report = {
        "contract": {
            "file": name,
            "kind": "project",
            "files": [{"path": record.get("path"), "status": record.get("status", "ok"),
                       "sha256": record.get("sha256", ""), "lines": record.get("lines", 0),
                       "pragma": record.get("pragma") or "", "solc": record.get("solc"),
                       "raw_detectors": record.get("raw_detectors", 0),
                       "candidates": record.get("candidates", 0),
                       "skipped": record.get("skipped") or {},
                       "error": record.get("error") or ""} for record in files],
            "scanned": len(scanned),
            "failed": len(files) - len(scanned),
            "lines": sum(record.get("lines", 0) for record in files),
            "pragma": ", ".join(sorted({record["pragma"] for record in scanned if record.get("pragma")})),
            "solc": ", ".join(solc_used) or ", ".join(solc_tried),
            "solc_all": solc_used or solc_tried,
            "remaps": tools.get("remaps") or [],
            "recall_files": sorted({row.get("source_path") or "" for row in (recall or []) if row.get("source_path")}),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "elapsed_seconds": round(elapsed, 1),
        },
        "tools": {"slither": {"status": "ok" if rows else "empty", "version": tools.get("slither_version"),
                              "raw_detectors": tools.get("raw_detectors"), "alerts": len(rows),
                              "skipped": tools.get("skipped"),
                              "targets": [record.get("path") for record in files]}},
        "model": {
            "triage_adapter": tools.get("adapter"),
            "triage_status": tools.get("triage_status", "unknown"),
            "triage_note": tools.get("triage_note", ""),
            "discoveries_adapter": tools.get("discoveries_adapter"),
            "discoveries_status": tools.get("discoveries_status", "not_available"),
            "discoveries_note": tools.get("discoveries_note", ""),
            "discoveries_suppressed": tools.get("discoveries_suppressed", 0),
            "discoveries": discoveries or [],
        },
        "findings": findings,
        "merged": {
            "worth_fixing": worth,
            "needs_context": context,
            "suspect_false_positive": suspect,
            "tool_missed": [],
            "overridden_by_checks": overridden,
            "by_file": by_file,
            "counts": {"confirmed": len(worth), "likely": len(context),
                       "insufficient": len(suspect), "overridden": len(overridden),
                       "unjudged": len(unjudged), "total": len(findings)},
        },
        "coverage": {
            "tool_categories": sorted(seen),
            "recall_categories": sorted({row["category"] for row in (recall or [])}),
            "categories_with_no_tool_alert": [c for c in CATEGORIES if c not in seen],
            "note": "Slither has no built-in integer-overflow detector; Trace supplements arithmetic coverage "
                    "with local static patterns (unguarded pre-0.8, unchecked blocks, narrowing casts, "
                    "unchecked div-by-zero) plus the arithmetic_safety evidence card.",
        },
        "files": {"candidates": str(tools.get("candidates")), "triage_run": str(tools.get("triage"))},
        "report": str(out_path),
    }
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def run_project(args, started):
    """Project mode: preflight imports, pick targets, one Slither run each, one merged report."""
    root = args.file.resolve()
    if not root.is_dir():
        print("error: --project expects a directory, got %s" % root, file=sys.stderr)
        raise SystemExit(2)
    files = project_intake.sol_files(root)
    if not files:
        print("error: no .sol file found under %s" % root, file=sys.stderr)
        raise SystemExit(2)
    table = project_intake.preflight(root, files, triage_scan.DEPENDENCY_REMAPS)
    targets, untargeted = project_intake.select_targets(table, files, args.max_targets, args.targets)
    if not targets:
        print("error: no scan target in %s (--targets %s)" % (root, ", ".join(args.targets or []) or "unset"),
              file=sys.stderr)
        raise SystemExit(2)
    problems = {}
    for rel in targets:
        found = project_intake.unique(project_intake.transitive_problems(table, rel))
        if found:
            problems[rel] = found
    blocked_all = len(problems) == len(targets)
    if blocked_all:
        for message in project_intake.unique([m for rel in targets for m in problems[rel]]):
            print("error: %s" % message, file=sys.stderr)
        print("error: none of the %d selected file(s) can build against the bundled dependencies; "
              "pattern recall still runs on the whole project" % len(targets), file=sys.stderr)

    name = args.name or root.name
    scan = triage_scan.scan_project_targets(root, targets, args.out, name, problems=problems)
    rows = scan["rows"]
    lines_by_file = project_lines(root, files)
    recall, suppressed = project_recall(root, files, rows, args.no_discover)
    target = scan["merged"]
    if recall:
        combined = args.out / ("candidates-%s.combined.jsonl" % triage_scan._slug(name))
        combined.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows + recall),
                            encoding="utf-8")
        target = combined
    tools = {"candidates": target, "adapter": args.adapter, "slither_version": slither_version(),
             "solc": scan["solc"], "raw_detectors": scan["summary"]["raw_detectors"],
             "skipped": scan["summary"]["skipped"], "files": scan["files"], "remaps": scan["remaps"]}

    triage_rows, triage_path = [], args.out / ("triage-%s.jsonl" % triage_scan._slug(name))
    if (rows or recall) and not args.no_model:
        try:
            remote_triage(target, triage_path, args.adapter, args.batch)
            triage_rows = load_jsonl(triage_path)
            tools["triage_status"] = "ok"
        except Exception as exc:
            triage_rows, triage_path = [], None
            tools["triage_status"] = "unavailable"
            tools["triage_note"] = str(exc)[:200]
    elif rows or recall:
        triage_path = None
        tools["triage_status"] = "skipped"
    tools["triage"] = triage_path

    discoveries, kept = project_discoveries(recall, triage_rows, lines_by_file, root=root)
    tools["discoveries_adapter"] = args.adapter
    if args.no_discover:
        tools["discoveries_status"] = "skipped"
        tools["discoveries_note"] = "Pattern recall was disabled for this run."
    elif not triage_rows:
        tools["discoveries_status"] = "unavailable"
        tools["discoveries_note"] = "Recall proposed %d site(s) but the judge was unavailable." % len(recall)
    else:
        tools["discoveries_status"] = "ok" if discoveries else "empty"
        tools["discoveries_note"] = ("Pattern recall proposed %d site(s) outside Slither's alerts across %d "
                                     "file(s); the judge kept %d as worth a look."
                                     % (len(recall), len(lines_by_file), kept))
    if suppressed:
        tools["discoveries_suppressed"] = len(suppressed)

    out_path = args.out / ("report-%s.json" % triage_scan._slug(name))
    report = build_project_report(rows, triage_rows, lines_by_file, tools, out_path,
                                  time.time() - started, name, discoveries, recall, root=root)
    print(json.dumps({"report": report["report"], "kind": "project",
                      "files": report["contract"]["scanned"], "alerts": len(rows),
                      "recall": len(recall), "discoveries": len(discoveries),
                      "counts": report["merged"]["counts"], "solc": report["contract"]["solc"],
                      "failed": [{"path": record["path"], "error": record.get("error", "")}
                                 for record in scan["files"] if record.get("status") != "ok"],
                      "elapsed": report["contract"]["elapsed_seconds"]}, ensure_ascii=False))
    if not scan["files"] or all(record.get("status") != "ok" for record in scan["files"]):
        for record in scan["files"]:
            print("error: %s: %s" % (record["path"], record.get("error", "no candidates")), file=sys.stderr)
        raise SystemExit(3)
    if blocked_all:
        raise SystemExit(3)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("file", type=Path)
    parser.add_argument("--out", type=Path, default=ROOT / "results/product-v1/out")
    parser.add_argument("--project", action="store_true", help="treat the path as a project directory")
    parser.add_argument("--name", default=None, help="project name for the report and output files")
    parser.add_argument("--targets", nargs="*", default=None, help="project-relative files to scan")
    parser.add_argument("--max-targets", type=int, default=12)
    parser.add_argument("--adapter", default=ADAPTER)
    parser.add_argument("--batch", type=int, default=8)
    parser.add_argument("--no-model", action="store_true", help="Slither only, skip the remote triage call")
    parser.add_argument("--discover-adapter", default="detect-pipe/epoch-1")
    parser.add_argument("--no-discover", action="store_true", help="skip the independent-discovery pass")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    started = time.time()
    if args.project:
        return run_project(args, started)
    path = args.file.resolve()
    source_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()

    build_error, summary = "", {}
    try:
        target, rows = triage_scan.scan_file(path, args.out)
    except (OSError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        target, rows, build_error = None, [], str(exc)[:600]
        print("error: %s" % build_error, file=sys.stderr)
    recall = [] if args.no_discover else recall_rows(
        path, "rec-" + "".join(ch for ch in path.stem.lower() if ch.isalnum())[:12])
    covered = [(r["lines"][0], r["lines"][1]) for r in rows]
    suppressed = [c for c in recall if any(lo - 3 <= c["lines"][0] <= hi + 3 for lo, hi in covered)]
    drop = {id(c) for c in suppressed}
    recall = [c for c in recall if id(c) not in drop]
    if recall:
        combined = args.out / ("candidates-%s.combined.jsonl" % path.stem)
        combined.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows + recall),
                            encoding="utf-8")
        target = combined
    tools = {"candidates": target, "adapter": args.adapter, "slither_version": slither_version(),
             "build_error": build_error}
    summary_path = (args.out / ("candidates-%s.jsonl" % path.stem)).with_suffix(".summary.json")
    if summary_path.exists():
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    tools.update({"solc": summary.get("solc"), "raw_detectors": summary.get("raw_detectors"),
                  "skipped": summary.get("skipped")})

    triage_rows, triage_path = [], args.out / ("triage-%s.jsonl" % path.stem)
    if (rows or recall) and not args.no_model:
        try:
            remote_triage(target, triage_path, args.adapter, args.batch)
            triage_rows = load_jsonl(triage_path)
            tools["triage_status"] = "ok"
        except Exception as exc:
            triage_rows, triage_path = [], None
            tools["triage_status"] = "unavailable"
            tools["triage_note"] = str(exc)[:200]
    elif rows or recall:
        triage_path = None
        tools["triage_status"] = "skipped"
    tools["triage"] = triage_path

    discoveries = []
    judged = {row["cid"]: row for row in triage_rows}
    kept = 0
    for cand in recall:
        hit = judged.get(cand["cid"], {})
        parsed = hit.get("parsed") or {}
        verdict = parsed.get("verdict") or "unparsed"
        snippet_rows = snippet(cand, source_lines)
        checks = checks_for(cand["detector"], cand["lines"], snippet_rows, verdict, source_lines,
                            cand.get("fn_sig") or "", path=path, project_root=path.parent)
        effective = effective_verdict(checks, verdict)
        if effective not in ("confirmed", "likely"):
            continue
        kept += 1
        line = cand["lines"][0]
        lo, hi = max(1, line - 4), min(len(source_lines), line + 4)
        discoveries.append({
            "category": parsed.get("category") or cand["category"],
            "detector": cand["detector"],
            "line": line,
            "verdict": effective,
            "quote": parsed.get("evidence_quote") or (source_lines[line - 1].strip() if 0 < line <= len(source_lines) else ""),
            "reason": parsed.get("reason") or cand.get("tool_text", ""),
            "checks": checks,
            "flow": _flow(cand, source_lines, path=path, project_root=path.parent),
            "snippet": [{"n": n, "text": source_lines[n - 1]} for n in range(lo, hi + 1)],
            "source": "pattern_recall+judge",
        })
    tools["discoveries_adapter"] = args.adapter
    if args.no_discover:
        tools["discoveries_status"] = "skipped"
        tools["discoveries_note"] = "Pattern recall was disabled for this run."
    elif not triage_rows:
        tools["discoveries_status"] = "unavailable"
        tools["discoveries_note"] = "Recall proposed %d site(s) but the judge was unavailable." % len(recall)
    else:
        tools["discoveries_status"] = "ok" if discoveries else "empty"
        if recall:
            tools["discoveries_note"] = ("Pattern recall proposed %d site(s) outside Slither's alerts; the judge "
                                         "kept %d as worth a look." % (len(recall), kept))
        else:
            tools["discoveries_note"] = ("Every pattern-recall candidate landed on a line Slither already alerts, "
                                         "so none was judged separately.")
    if suppressed:
        tools["discoveries_suppressed"] = len(suppressed)
        if recall:
            tools["discoveries_note"] += (" %d candidate(s) on lines Slither already alerts were not re-judged."
                                          % len(suppressed))

    report = build_report(path, rows, triage_rows, source_lines, tools,
                          args.out / ("report-%s.json" % path.stem), time.time() - started,
                          discoveries, recall)
    print(json.dumps({"report": report["report"], "alerts": len(rows), "recall": len(recall),
                      "discoveries": len(discoveries),
                      "counts": report["merged"]["counts"], "solc": report["contract"]["solc"],
                      "pragma": report["contract"]["pragma"],
                      "failed": [{"path": record["path"], "error": record.get("error", "")}
                                 for record in report["contract"]["files"] if record["status"] != "ok"],
                      "elapsed": report["contract"]["elapsed_seconds"]}, ensure_ascii=False))
    if build_error:
        raise SystemExit(3)


if __name__ == "__main__":
    main()
