"""Run Slither on the frozen validation sources, keeping raw evidence for rescoring."""
import argparse
import gzip
import hashlib
import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from eval_a5 import load_gold

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data/raw"
OUT = ROOT / "results/a6"


def compiler_version(source):
    pragmas = re.findall(r"^\s*pragma\s+solidity\s+([^;]+);", source, re.M)
    if pragmas == ["0.4.9"]:
        return "0.4.9"
    if pragmas and all(p.startswith("^0.4.") for p in pragmas):
        return "0.4.25"
    if pragmas and all(p.startswith("^0.5.") or p == ">=0.4.21 <0.6.0" for p in pragmas):
        return "0.5.17"
    raise ValueError(f"Unrecognized validation pragmas: {pragmas}")


def scan(row, args):
    cid, rel = row["contract_id"], row["source_path"]
    path = RAW / rel
    version = compiler_version(path.read_text(encoding="utf-8-sig"))
    compiler = args.compilers.resolve() / version / "solc.exe"
    record = dict(contract_id=cid, source=row["source"], source_path=rel,
                  source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), compiler=version,
                  compiled=False, state="compile_failed")
    try:
        result = subprocess.run([compiler, "--bin", path.name], cwd=path.parent,
                                capture_output=True, timeout=90)
        if result.returncode:
            record["error"] = result.stderr.decode(errors="replace") or str(result.returncode)
            return record
        record.update(compiled=True, state="scan_failed")
        command = [args.slither, path.name, "--solc", str(compiler)]
        options = dict(cwd=path.parent, capture_output=True, timeout=150,
                       env={**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"})
        result = subprocess.run([*command, "--json", "-"], **options)
        if not result.stdout.strip():
            diagnostic = subprocess.run(command, **options)
            record["error"] = diagnostic.stderr.decode(errors="replace")[-4000:] or f"Slither exit {result.returncode}"
            return record
        payload = json.loads(result.stdout)
        if payload.get("success") is not True or not isinstance(payload.get("results"), dict):
            record["error"] = str(payload.get("error") or result.stderr.decode(errors="replace"))
            return record
        name = hashlib.sha256(cid.encode()).hexdigest()[:20] + ".json.gz"
        (OUT / "raw" / name).write_bytes(gzip.compress(result.stdout, mtime=0))
        record.update(state="success", report=name,
                      alerts=len(payload["results"].get("detectors", [])))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        record["error"] = str(exc)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compilers", type=Path, default=OUT / "compilers")
    parser.add_argument("--slither", default="slither")
    parser.add_argument("--workers", default=3, type=int)
    parser.add_argument("--retry-failed", action="store_true")
    args = parser.parse_args()
    slither_version = subprocess.check_output([args.slither, "--version"], text=True).strip()
    rows = load_gold("validation", False)
    unique = {r["contract_id"]: r for r in rows}
    (OUT / "raw").mkdir(exist_ok=True, parents=True)
    completed = {}
    if args.retry_failed:
        previous = json.loads((OUT / "scans.json").read_text(encoding="utf-8"))
        if previous["slither"] != slither_version:
            raise ValueError("Scanner version changed")
        for rec in previous["records"]:
            path = RAW / unique[rec["contract_id"]]["source_path"]
            if (rec["state"] == "success" and (OUT / "raw" / rec["report"]).is_file()
                    and rec["source_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()):
                completed[rec["contract_id"]] = rec
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        pending = [row for cid, row in unique.items() if cid not in completed]
        for record in pool.map(lambda r: scan(r, args), pending):
            completed[record["contract_id"]] = record
    ledger = [completed[cid] for cid in unique]
    (OUT / "scans.json").write_text(json.dumps(dict(slither=slither_version, records=ledger),
                                               indent=2), encoding="utf-8")
    from score_a6 import main as rescore
    rescore()


if __name__ == "__main__":
    main()
