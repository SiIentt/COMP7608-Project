"""Scan a fresh Solidity file with local Slither and build triage candidates.

Turns the fixed-pool Phase 1 builder into a scan-agnostic one: any .sol that the
local compiler cache can build becomes a list of candidates in the same schema
triage_runner.build() expects.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from triage_candidates import MAPPING, anchor, build_slice, signature

# Detectors mapped only for fresh/project scans; results/a6 stays the frozen A7 table.
EXTRA_MAPPING = {
    "unchecked-transfer": "unchecked_low_level_calls",
    "arbitrary-send-erc20": "access_control",
    "incorrect-modifier": "access_control",
    "incorrect-shift": "arithmetic",
    "calls-loop": "denial_of_service",
    "costly-loop": "denial_of_service",
}
SCAN_MAPPING = dict(MAPPING, **EXTRA_MAPPING)

ROOT = Path(__file__).resolve().parent


def _resolve_slither():
    env_val = os.environ.get("REVIEW_SLITHER", "").strip()
    if env_val:
        return Path(env_val)
    sib = Path(sys.executable).parent / ("slither.exe" if os.name == "nt" else "slither")
    if sib.exists():
        return sib
    found_cli = shutil.which("slither")
    return Path(found_cli) if found_cli else Path("slither")


SLITHER = _resolve_slither()


def _ascii_compiler(version, exe):
    """Mirror compilers sitting under a non-ASCII path into an ASCII cache."""
    if not any(ord(ch) > 127 for ch in str(exe)):
        return exe
    env_cache = os.environ.get("REVIEW_SOLC_CACHE", "").strip()
    cache_root = Path(env_cache) if env_cache else (Path(tempfile.gettempdir()) / "comp7608-solc")
    dst = cache_root / version / ("solc.exe" if str(exe).lower().endswith(".exe") else exe.name)
    if not dst.exists() or dst.stat().st_size != exe.stat().st_size:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(exe, dst)
    return dst


def _discover_compilers():
    found = {}
    if os.name == "nt":
        for exe in sorted((ROOT / "results/a6/compilers").glob("*/solc.exe")):
            ver = exe.parent.name
            found[ver] = _ascii_compiler(ver, exe)
    else:
        for exe in sorted((ROOT / "results/a6/compilers").glob("*/solc")):
            if exe.is_file():
                ver = exe.parent.name
                found[ver] = _ascii_compiler(ver, exe)
    for exe in sorted(Path.home().glob(".solc-select/artifacts/solc-*/solc-*")):
        if exe.is_file():
            ver = exe.parent.name.replace("solc-", "")
            found.setdefault(ver, _ascii_compiler(ver, exe))
    sys_solc = shutil.which("solc")
    if sys_solc:
        try:
            proc = subprocess.run([sys_solc, "--version"], capture_output=True, text=True, timeout=5)
            m = re.search(r"Version:\s*(\d+\.\d+\.\d+)", (proc.stdout or "") + (proc.stderr or ""))
            if m:
                found.setdefault(m.group(1), Path(sys_solc))
        except Exception:
            pass
    return found


COMPILERS = _discover_compilers()

DEPENDENCY_REMAPS = {
    "forge-std/": ROOT / "data/raw/era08/forge-std/src",
    # hardhat/console.sol and forge-std's console.sol are the same logging shim;
    # projects that print with console2/console compile against the foundry copy.
    "hardhat/": ROOT / "data/raw/era08/forge-std/src",
    "@openzeppelin/contracts/": ROOT / "data/raw/era08/openzeppelin-contracts/contracts",
    "@openzeppelin/": ROOT / "data/raw/era08/openzeppelin-contracts",
    "solmate/": ROOT / "data/raw/era08/solmate/src",
    "solady/": ROOT / "data/raw/era08/solady/src",
    "@solady/": ROOT / "data/raw/era08/solady/src",
}


def dependency_remaps(project_root, extra=None):
    """Remappings for imports the project does not vendor itself."""
    project_root = Path(project_root)
    remaps = list(extra or [])
    for prefix, path in DEPENDENCY_REMAPS.items():
        if not path.is_dir():
            continue
        if (project_root / prefix.rstrip("/")).exists():
            continue
        try:
            target = Path(os.path.relpath(path, project_root)).as_posix()
        except ValueError:  # another drive (an uploaded project's temp dir): solc takes absolute remaps
            target = Path(path).as_posix()
        remaps.append("%s=%s/" % (prefix, target) if not target.endswith("/") else "%s=%s" % (prefix, target))
    return remaps


def pragma_versions(source):
    import re
    match = re.search(r"pragma\s+solidity\s+([^;]+);", source)
    if not match:
        return ""
    return match.group(1).strip()


def _parse_version(text):
    return tuple(int(p) for p in text.split(".")[:3])


def pragma_specs(pragma):
    """Return [(op, (maj, min, patch))] for one pragma constraint string."""
    out = []
    for raw in (pragma or "").split():
        token = raw.strip()
        if not token:
            continue
        op = ""
        for candidate in (">=", "<=", "^", "~", ">", "<", "="):
            if token.startswith(candidate):
                op = candidate
                token = token[len(candidate):]
                break
        token = token.strip()
        if not token or token[0] not in "0123456789":
            continue
        if token.count(".") == 0:
            token += ".0.0"
        elif token.count(".") == 1:
            token += ".0"
        try:
            out.append((op or "=", _parse_version(token)))
        except ValueError:
            continue
    return out


def _satisfies(version, specs):
    v = _parse_version(version)
    for op, target in specs:
        if op == "^":
            upper = (0, target[1] + 1, 0) if target[0] == 0 else (target[0] + 1, 0, 0)
            if not (target <= v < upper):
                return False
        elif op == "~":
            if not (target <= v < (target[0], target[1] + 1, 0)):
                return False
        elif op == ">=":
            if v < target:
                return False
        elif op == "<=":
            if v > target:
                return False
        elif op == ">":
            if v <= target:
                return False
        elif op == "<":
            if v >= target:
                return False
        elif op == "=" and v != target:
            return False
    return True


def resolve_versions(pragma):
    """Installed compilers satisfying the pragma, newest first."""
    specs = pragma_specs(pragma)
    installed = sorted((v for v, p in COMPILERS.items() if p.is_file()),
                       key=_parse_version)
    if not specs:
        return installed
    fitting = [v for v in installed if _satisfies(v, specs)]
    return fitting or installed


ARROW_RE = re.compile(r"^\s*-->\s+(.+?):(\d+):(\d+):?\s*$")
VERSION_ERROR = "Source file requires different compiler version"
NOT_FOUND_RE = re.compile(r'Source "([^"]+)" not found')
CURRENT_RE = re.compile(r"current compiler is ([0-9][0-9.]*)")


def _decode(raw):
    return raw.decode("utf8", "replace") if isinstance(raw, bytes) else (raw or "")


def _first_arrow(text):
    for line in text.splitlines():
        match = ARROW_RE.match(line)
        if match:
            return match.group(1), int(match.group(2))
    return None, None


def _read_pragma(path_text, workdir):
    if not path_text:
        return ""
    candidate = Path(path_text) if Path(path_text).is_absolute() else Path(workdir) / path_text
    try:
        return pragma_versions(candidate.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""


def display_path(path_text, workdir):
    """Third-party source path -> the import prefix it was remapped from."""
    candidate = Path(path_text) if Path(path_text).is_absolute() else Path(workdir) / path_text
    try:
        resolved = candidate.resolve()
    except OSError:
        return path_text
    for prefix, dep_root in DEPENDENCY_REMAPS.items():
        try:
            return prefix + resolved.relative_to(Path(dep_root).resolve()).as_posix()
        except ValueError:
            continue
    return candidate.as_posix()


def readable_build_error(output, name, workdir):
    """One readable line for a failed solc build: missing import, pragma clash, else first error."""
    text = _decode(output).strip()
    if not text:
        return ""
    shown, line_no = _first_arrow(text)
    if VERSION_ERROR in text:
        version = CURRENT_RE.search(text)
        return ("dependency pragma conflict: %s requires %s, which solc %s cannot build "
                "together with %s" % (display_path(shown, workdir) if shown else "a dependency",
                                      _read_pragma(shown, workdir) or "an unknown version",
                                      version.group(1) if version else "the selected version",
                                      Path(name).name))
    not_found = NOT_FOUND_RE.search(text)
    if not_found:
        return "unresolved import %s (imported by %s)" % (not_found.group(1), Path(name).name)
    for line in text.splitlines():
        if line.startswith("Error:"):
            where = " (%s:%s)" % (Path(shown).name, line_no) if shown else ""
            return "solc cannot build %s: %s%s" % (Path(name).name, line.strip()[:300], where)
    return ""


def pick_compiler(name, workdir, pragma, remaps=None, attempts=5):
    tried, diagnostic = [], ""
    candidates = resolve_versions(pragma)
    exact = [v for v in candidates if pragma and v in pragma]
    candidates = exact + [v for v in candidates if v not in exact]
    for version in candidates[:attempts]:
        compiler = COMPILERS[version]
        command = [str(compiler), "--bin", name] + list(remaps or [])
        try:
            run = subprocess.run(command, cwd=workdir, capture_output=True, timeout=180)
        except subprocess.TimeoutExpired:
            tried.append(version + "(timeout)")
            continue
        if run.returncode == 0 and b"Binary:" in run.stdout:
            return version, compiler, tried
        tried.append(version)
        output = _decode(run.stderr) or _decode(run.stdout)
        if not diagnostic or VERSION_ERROR in output or NOT_FOUND_RE.search(output):
            diagnostic = output
    error = ValueError(readable_build_error(diagnostic, name, workdir)
                       or "no local compiler builds this file; tried %s" % ", ".join(tried))
    error.tried = tried
    raise error


def run_slither(name, workdir, compiler, remaps=None):
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf8"}
    common = [str(SLITHER), name, "--solc", str(compiler)]
    if remaps:
        common += ["--solc-remaps", " ".join(remaps)]
    run = subprocess.run(common + ["--json", "-"],
                         cwd=workdir, capture_output=True, timeout=600, env=env)
    if not run.stdout.strip():
        diagnostic = subprocess.run(common,
                                    cwd=workdir, capture_output=True, timeout=600, env=env)
        tail = (diagnostic.stderr or diagnostic.stdout).decode("utf8", "replace").strip().splitlines()
        raise ValueError("slither produced no report (exit %s): %s" % (run.returncode, " ".join(tail[-3:])[:400]))
    payload = json.loads(run.stdout.decode("utf8", "replace"))
    if not payload.get("success"):
        raise ValueError("slither reported success=false: %s" % json.dumps(payload.get("error"))[:300])
    return payload


def candidates_for(payload, source_lines, name, contract_id, source):
    detectors = (payload.get("results") or {}).get("detectors") or []
    rows, seen, skipped = [], set(), {}
    for detector in detectors:
        check = detector.get("check")
        if check not in SCAN_MAPPING:
            skipped["unmapped_%s" % check] = skipped.get("unmapped_%s" % check, 0) + 1
            continue
        span = anchor(detector, name)
        if span is None:
            skipped["no_anchor"] = skipped.get("no_anchor", 0) + 1
            continue
        start, end = span
        key = (check, start)
        if key in seen:
            skipped["duplicate"] = skipped.get("duplicate", 0) + 1
            continue
        seen.add(key)
        first, last = build_slice(source_lines, start, end, len(source_lines))
        rows.append({
            "cid": "",
            "contract_id": contract_id,
            "source": source,
            "file": name,
            "detector": check,
            "category": SCAN_MAPPING[check],
            "lines": [start, end],
            "impact": detector.get("impact"),
            "confidence": detector.get("confidence"),
            "tool_text": (detector.get("description") or "").strip()[:400],
            "fn_sig": signature(source_lines, start),
            "slice_lines": [first, last],
            "slice": ["%d: %s" % (n, source_lines[n - 1]) for n in range(first, last + 1)],
            "truncated": bool(last < max(end, start) + 8 or first > max(1, start - 8)),
        })
    return rows, skipped, len(detectors)


def scan_file(path, out_dir, reuse=None):
    source = path.read_text(encoding="utf-8", errors="replace")
    pragma = pragma_versions(source)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        shutil.copy2(path, work / path.name)
        if reuse:
            payload = json.loads(Path(reuse).read_text(encoding="utf-8"))
            version = "reuse"
        else:
            version, compiler, _ = pick_compiler(path.name, work, pragma)
            payload = run_slither(path.name, work, compiler)
    source_lines = source.splitlines()
    contract_id = "scan:%s" % path.stem
    rows, skipped, total = candidates_for(payload, source_lines, path.name, contract_id, "local-scan")
    for index, row in enumerate(rows, 1):
        row["cid"] = "scan-%s-%04d" % (path.stem.lower()[:12], index)
    target = out_dir / ("candidates-%s.jsonl" % path.stem)
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    summary = {"file": path.name, "pragma": pragma, "solc": version,
               "raw_detectors": total, "candidates": len(rows),
               "skipped": skipped, "out": str(target)}
    target.with_suffix(".summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return target, rows


IMPORT_RE = None


def scan_file_with_deps(path, out_dir, reuse=None):
    """Scan a single file whose imports resolve against the bundled dependency tree."""
    import re
    source = path.read_text(encoding="utf-8", errors="replace")
    pragma = pragma_versions(source)
    work = ROOT / "data/raw/era08/_work" / path.stem
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    shutil.copy2(path, work / path.name)
    remaps = dependency_remaps(work)
    version, compiler, _ = pick_compiler(path.name, work, pragma, remaps)
    payload = run_slither(path.name, work, compiler, remaps)
    source_lines = source.splitlines()
    contract_id = "scan:%s" % path.stem
    rows, skipped, total = candidates_for(payload, source_lines, path.name, contract_id, "local-scan")
    for index, row in enumerate(rows, 1):
        row["cid"] = "scan-%s-%04d" % (path.stem.lower()[:12], index)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / ("candidates-%s.jsonl" % path.stem)
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    summary = {"file": path.name, "pragma": pragma, "solc": version, "remaps": remaps,
               "raw_detectors": total, "candidates": len(rows), "skipped": skipped, "out": str(target)}
    target.with_suffix(".summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return target, rows


def scan_project(project_root, target, out_dir, remaps=None):
    """Scan one file inside a multi-file project (relative imports, remapped deps)."""
    project_root = Path(project_root).resolve()
    target = Path(target).resolve()
    rel = target.relative_to(project_root).as_posix()
    source = target.read_text(encoding="utf-8", errors="replace")
    pragma = pragma_versions(source)
    remap_list = dependency_remaps(project_root, remaps)
    version, compiler, _ = pick_compiler(rel, project_root, pragma, remap_list)
    payload = run_slither(rel, project_root, compiler, remap_list)
    source_lines = source.splitlines()
    contract_id = "proj:%s" % rel
    rows, skipped, total = candidates_for(payload, source_lines, rel, contract_id, rel)
    if not rows and payload.get("results", {}).get("detectors"):
        rows, skipped, total = candidates_for(payload, source_lines, target.name, contract_id, rel)
    for index, row in enumerate(rows, 1):
        row["cid"] = "proj-%s-%04d" % (Path(rel).stem.lower()[:14], index)
        row["source_path"] = rel
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target_file = out_dir / ("candidates-%s.jsonl" % Path(rel).stem)
    with target_file.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    summary = {"file": rel, "pragma": pragma, "solc": version, "remaps": remap_list,
               "raw_detectors": total, "candidates": len(rows), "skipped": skipped}
    print(json.dumps(summary, ensure_ascii=False))
    return target_file, rows, summary


def _slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(text).replace("/", ".")).strip("_")[:80]


def scan_project_targets(project_root, targets, out_dir, name=None, problems=None):
    """Scan several files of one project: one Slither run per target, merged candidates.

    Each target compiles with its own imports, so a project with broken siblings still
    yields candidates for the files that build. Returns one record per target so the
    report can show per-file statistics and per-file failure reasons.
    """
    project_root = Path(project_root).resolve()
    name = name or project_root.name
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    remap_list = dependency_remaps(project_root)
    rows, files, used, skipped_all, detectors = [], [], set(), {}, 0
    for rel in targets:
        rel = str(rel).replace("\\", "/")
        target = project_root / rel
        record = {"path": rel, "status": "ok", "solc": None, "pragma": "", "raw_detectors": 0,
                  "candidates": 0, "skipped": {}, "lines": 0, "sha256": ""}
        if (problems or {}).get(rel):
            record.update(status="failed", error="; ".join(problems[rel]))
            files.append(record)
            continue
        try:
            source = target.read_text(encoding="utf-8", errors="replace")
            pragma = pragma_versions(source)
            version, compiler, _ = pick_compiler(rel, project_root, pragma, remap_list)
            payload = run_slither(rel, project_root, compiler, remap_list)
        except (OSError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            record.update(status="failed", error=str(exc)[:600],
                          solc_tried=list(getattr(exc, "tried", [])))
            files.append(record)
            continue
        source_lines = source.splitlines()
        contract_id = "proj:%s" % rel
        file_rows, skipped, total = candidates_for(payload, source_lines, rel, contract_id, rel)
        if not file_rows and (payload.get("results") or {}).get("detectors"):
            file_rows, skipped, total = candidates_for(payload, source_lines, Path(rel).name, contract_id, rel)
        stem = Path(rel).stem.lower()[:14]
        for index, row in enumerate(file_rows, 1):
            cid = "proj-%s-%04d" % (stem, index)
            if cid in used:
                cid = "proj-%s-%s-%04d" % (stem, hashlib.sha1(rel.encode("utf-8")).hexdigest()[:4], index)
            used.add(cid)
            row["cid"] = cid
            row["source_path"] = rel
        with (out_dir / ("candidates-%s.jsonl" % _slug(rel))).open("w", encoding="utf-8", newline="\n") as handle:
            for row in file_rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        record.update(solc=version, pragma=pragma, raw_detectors=total, candidates=len(file_rows),
                      skipped=skipped, lines=len(source_lines),
                      sha256=hashlib.sha256(target.read_bytes()).hexdigest())
        files.append(record)
        rows.extend(file_rows)
        detectors += total
        for key, value in skipped.items():
            skipped_all[key] = skipped_all.get(key, 0) + value
    merged = out_dir / ("candidates-%s.jsonl" % _slug(name))
    with merged.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    summary = {"project": name, "root": str(project_root),
               "solc": sorted({record["solc"] for record in files if record["solc"]}),
               "remaps": remap_list, "targets": [record["path"] for record in files],
               "files": files, "raw_detectors": detectors, "candidates": len(rows),
               "skipped": skipped_all, "out": str(merged)}
    (out_dir / ("scan-%s.summary.json" % _slug(name))).write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: value for key, value in summary.items() if key != "files"}, ensure_ascii=False))
    return {"rows": rows, "files": files, "summary": summary, "merged": merged,
            "remaps": remap_list, "solc": summary["solc"]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--project", type=Path, default=None,
                        help="treat files as paths inside this project root")
    parser.add_argument("--out", type=Path, default=ROOT / "results/triage-v1/unseen")
    parser.add_argument("--reuse", type=Path, default=None,
                        help="single-slither-json to reuse for the first file")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    combined, failures = [], []
    for index, path in enumerate(args.files):
        try:
            if args.project:
                target, rows, _ = scan_project(args.project, path, args.out)
            else:
                target, rows = scan_file(path, args.out, args.reuse if index == 0 else None)
        except (OSError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            failures.append({"file": path.name, "error": str(exc)[:400]})
            print(json.dumps(failures[-1], ensure_ascii=False))
            continue
        combined.extend(rows)
    if failures:
        (args.out / "scan-failures.json").write_text(
            json.dumps(failures, ensure_ascii=False, indent=2), encoding="utf-8")
    if len(args.files) > 1:
        merged = args.out / "candidates-unseen.jsonl"
        with merged.open("w", encoding="utf-8", newline="\n") as handle:
            for row in combined:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(json.dumps({"merged": str(merged), "candidates": len(combined)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
