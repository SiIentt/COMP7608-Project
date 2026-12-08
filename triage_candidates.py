"""Build triage candidates from stored Slither reports (Phase 1).

One candidate = one mapped Slither detector anchored to a single source location,
with a line-numbered excerpt and the enclosing function signature.
"""
import gzip
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results/triage-v1"
RAW = ROOT / "results/a6/raw"
MAPPING = json.loads((ROOT / "results/a6/detector-mapping.json").read_text(encoding="utf-8"))
SCANS_PATH = ROOT / "results/a6/scans.json"
SCANS = json.loads(SCANS_PATH.read_text(encoding="utf-8")) if SCANS_PATH.exists() else {}

PAD = 8
MAX_SLICE = 25


def anchor(detector, filename):
    """First node element inside this file; mirrors score_a6.anchor()."""
    for element in detector.get("elements", []):
        mapping = element.get("source_mapping") or {}
        rel = (mapping.get("filename_relative") or "").replace("\\", "/").removeprefix("./")
        lines = mapping.get("lines") or []
        if rel != filename or mapping.get("is_dependency") or not lines:
            continue
        if not all(type(n) is int and n >= 1 for n in lines):
            continue
        if element.get("type") == "node":
            return min(lines), max(lines)
    return None


def signature(source_lines, start):
    for idx in range(min(start, len(source_lines)) - 1, max(0, start - 40) - 1, -1):
        text = source_lines[idx]
        if "function " in text and ("{" in text or ")" in text):
            return text.strip()[:160]
    return ""


def build_slice(source_lines, start, end, height):
    first = max(1, start - PAD)
    last = min(height, max(end, start) + PAD)
    if last - first + 1 > MAX_SLICE:
        last = first + MAX_SLICE - 1
        if last < end:
            first = max(1, end - MAX_SLICE + 1)
            last = first + MAX_SLICE - 1
    return first, last


def main():
    records = {record["report"]: record for record in SCANS["records"] if record.get("report")}
    rows = []
    seen = set()
    stats = Counter()
    for report_name, record in sorted(records.items()):
        raw = RAW / report_name
        if not raw.is_file():
            stats["missing_report"] += 1
            continue
        payload = json.load(gzip.open(raw, "rt", encoding="utf-8"))
        detectors = (payload.get("results") or {}).get("detectors") or []
        source_path = ROOT / "data/raw" / record["source_path"]
        if not source_path.is_file():
            stats["missing_source"] += 1
            continue
        source_lines = source_path.read_text(encoding="utf-8", errors="replace").splitlines()
        filename = Path(record["source_path"]).name
        for detector in detectors:
            check = detector.get("check")
            if check not in MAPPING:
                continue
            span = anchor(detector, filename)
            if span is None:
                stats["no_anchor"] += 1
                continue
            start, end = span
            key = (record["contract_id"], check, filename, start)
            if key in seen:
                stats["duplicate"] += 1
                continue
            seen.add(key)
            first, last = build_slice(source_lines, start, end, len(source_lines))
            rows.append({
                "cid": "",
                "contract_id": record["contract_id"],
                "source": record.get("source"),
                "file": filename,
                "detector": check,
                "category": MAPPING[check],
                "lines": [start, end],
                "impact": detector.get("impact"),
                "confidence": detector.get("confidence"),
                "tool_text": (detector.get("description") or "").strip()[:400],
                "fn_sig": signature(source_lines, start),
                "slice_lines": [first, last],
                "slice": [f"{n}: {source_lines[n - 1]}" for n in range(first, last + 1)],
                "truncated": bool(last < max(end, start) + PAD or first > max(1, start - PAD)),
            })
    rows.sort(key=lambda row: (row["contract_id"], row["detector"], row["lines"][0]))
    for index, row in enumerate(rows, 1):
        row["cid"] = f"a6c-{index:04d}"
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "candidates.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    summary = {
        "candidates": len(rows),
        "contracts": len({row["contract_id"] for row in rows}),
        "detectors": Counter(row["detector"] for row in rows).most_common(),
        "categories": Counter(row["category"] for row in rows).most_common(),
        "sources": Counter(row["source"] for row in rows).most_common(),
        "skipped": dict(stats),
        "max_slice": max(len(row["slice"]) for row in rows),
        "with_signature": sum(1 for row in rows if row["fn_sig"]),
        "truncated": sum(1 for row in rows if row["truncated"]),
    }
    (OUT / "candidates.summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
