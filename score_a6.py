"""Project offline Slither reports onto A4 windows and compare using the A5 scorer."""
import gzip
import hashlib
import json
from collections import Counter, defaultdict

from eval_a5 import grouped, load_gold, percent, read_jsonl
from run_a6 import OUT, RAW, ROOT

MAPPING = {
    "tx-origin": "access_control", "suicidal": "access_control",
    "arbitrary-send": "access_control", "arbitrary-send-eth": "access_control",
    "reentrancy-eth": "reentrancy", "reentrancy-no-eth": "reentrancy",
    "reentrancy-unlimited-gas": "reentrancy", "timestamp": "time_manipulation",
    "weak-prng": "bad_randomness", "unchecked-lowlevel": "unchecked_low_level_calls",
    "unchecked-send": "unchecked_low_level_calls", "divide-before-multiply": "arithmetic",
}


def anchor(detector, filename):
    """One alert contributes at most one source location. Prefer its first reported node."""
    candidates = []
    for e in detector["elements"]:
        sm = e["source_mapping"]
        rel = sm.get("filename_relative", "").replace("\\", "/")
        if rel.removeprefix("./") != filename or sm.get("is_dependency") or not sm.get("lines"):
            continue
        lines = sm["lines"]
        if not all(type(n) is int and n >= 1 for n in lines):
            raise ValueError("Invalid source coordinates")
        if e["type"] == "node":
            return min(lines), max(lines)
        if e["type"] in {"variable", "function", "modifier"}:
            candidates.append(min(lines))
    if candidates:
        return candidates[0], candidates[0]


def save(name, obj):
    (OUT / name).write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf8")


def main():
    rows = load_gold("validation", False)
    by_contract = defaultdict(list)
    for row in rows:
        if row["raw_line_ranges"] != [[row["start_line"], row["end_line"]]]:
            raise ValueError("Source coordinates require translation")
        by_contract[row["contract_id"]].append(row)
    scans = json.loads((OUT / "scans.json").read_text(encoding="utf8"))
    ledger = {r["contract_id"]: r for r in scans["records"]}
    if len(ledger) != len(scans["records"]) or set(ledger) != set(by_contract):
        raise ValueError("Incomplete scan ledger")
    history = RAW / "SolidiFI-benchmark/results/Slither/analyzed_buggy_contracts"
    models = {}
    for label, stem in [("底座", "base"), ("第 1 轮", "epoch1"), ("第 2 轮", "epoch2")]:
        preds = list(read_jsonl(ROOT / "results" / f"{stem}-validation.jsonl"))
        models[label] = {r["window_id"]: r for r in preds}
        if len(preds) != len(rows) or set(models[label]) != {r["window_id"] for r in rows}:
            raise ValueError("Model prediction coverage mismatch")
    notes = ["# A6 · Slither 与模型的验证集对照", "",
             "以合约记录计编译覆盖率，按 A5 规则在相同窗口上计分。定位要求同类且在 ±3 行内一对一匹配。", "",
             "| 本机扫描 | 总合约 | 编译成功 | 扫描成功 | 成功且零条原始告警 |",
             "|---|---:|---:|---:|---:|"]
    for src in ["smartbugs", "solidifi", "全部"]:
        bucket = [rec for rec in ledger.values() if src == "全部" or rec["source"] == src]
        notes.append(f"| {src} | {len(bucket)} | {sum(r['compiled'] for r in bucket)} | "
                     f"{sum(r['state']=='success' for r in bucket)} | {sum(r.get('alerts')==0 for r in bucket)} |")
    scores = {}
    for mode in ("local", "archived"):
        predictions, audit = {}, []
        for cid, windows in by_contract.items():
            rec = ledger[cid]
            path = RAW / rec["source_path"]
            if hashlib.sha256(path.read_bytes()).hexdigest() != rec["source_sha256"]:
                raise ValueError("Raw source changed")
            entry = dict(contract_id=cid, windows=len(windows))
            audit.append(entry)
            if mode == "local":
                entry["state"] = rec["state"]
                if entry["state"] != "success":
                    continue
                payload = json.loads(gzip.decompress((OUT / "raw" / rec["report"]).read_bytes()))
            else:
                copy = history / path.parent.name / path.name
                report = copy.parent / "results" / (copy.name + ".json")
                if rec["source"] != "solidifi" or not report.is_file():
                    entry["state"] = "no_archived_report"
                    continue
                if not copy.is_file() or copy.read_bytes() != path.read_bytes():
                    entry["state"] = "source_mismatch"
                    continue
                payload = json.loads(report.read_bytes())
            if payload.get("success") is not True or not isinstance(payload.get("results"), dict):
                entry["state"] = "report_failed"
                continue
            entry["state"] = "success"
            alerts = payload["results"].get("detectors", [])
            entry["detectors"] = Counter(d["check"] for d in alerts)
            counts = Counter()
            window_items = defaultdict(set)
            for detector in alerts:
                cat = MAPPING.get(detector["check"])
                if cat is None:
                    counts["unmapped"] += 1
                    continue
                span = anchor(detector, path.name)
                if span is None:
                    counts["missing_anchor"] += 1
                    continue
                visible = [r["window_id"] for r in windows if r["start_line"] <= span[0]
                           and span[1] <= r["end_line"]]
                counts["visible" if visible else "outside_windows"] += 1
                for wid in visible:
                    window_items[wid].add((cat, *span))
            entry["projection"] = counts
            for r in windows:
                wid = r["window_id"]
                predictions[wid] = dict(window_id=wid, response=json.dumps(sorted(window_items[wid])))
        selected = [r for r in rows if r["window_id"] in predictions]
        title = "本机 Slither " + scans["slither"] if mode == "local" else "SolidiFI 随库历史报告"
        notes += ["", "## " + title, "",
                  "| 方法 | 来源 | 窗口 | 合约 / 基础组 | 合约类别 macro-F1 | 定位命中 |",
                  "|---|---|---:|---:|---:|---:|"]
        scores[mode] = {}
        for method, responses in {"Slither": predictions, **models}.items():
            metrics = grouped(selected, responses)
            scores[mode][method] = metrics
            for src, d in metrics.items():
                notes.append(f"| {method} | {src} | {d['windows']} | {d['contracts']} / {d['groups']} | "
                             f"{percent(d['macro_f1'])} | {d['matched']}/{d['targets']} · {percent(d['hit_rate'])} |")
        save(mode+"-audit.json", audit)
        with (OUT / (mode+"-predictions.jsonl")).open("w", encoding="utf8") as f:
            for r in selected:
                f.write(json.dumps(predictions[r["window_id"]])+"\n")
        if mode == "local":
            compiled = [r for r in rows if ledger[r["contract_id"]]["compiled"]]
            attempted = dict(predictions)
            for r in compiled:
                if r["window_id"] not in attempted:
                    attempted[r["window_id"]] = {"error": ledger[r["contract_id"]]["state"]}
            scores["compiled"] = {}
            notes += ["", "### 所有编译成功的合约", "",
                      "扫描中断的窗口记为执行失败。该窗口仍计入分母，其标注计为未命中。", "",
                      "| 方法 | 执行失败窗口 | 合约类别 macro-F1 | 定位命中 |",
                      "|---|---:|---:|---:|"]
            for method, responses in {"Slither": attempted, **models}.items():
                groups = grouped(compiled, responses)
                scores["compiled"][method] = groups
                d = groups["all"]
                notes.append(f"| {method} | {d['states']['run_error']} | {percent(d['macro_f1'])} | "
                             f"{d['matched']}/{d['targets']} · {percent(d['hit_rate'])} |")
    save("scores.json", scores)
    save("detector-mapping.json", MAPPING)
    notes += ["", "## 如何解读", "",
              "本机 Slither 读取整份原始源码。模型读取冻结窗口。两者使用同一批验证窗口、原始行号和评分器。"
              "每条已映射告警选取报告中的第一个本文件语句节点；仅有声明时取声明首行。只投影到完整覆盖该位置的窗口，合约内去重。"
              "每条告警至多贡献一个位置，这可能漏掉次要证据。", "",
              "仅对 detector-mapping.json 中含义明确的规则计分。样式建议、只提示低级调用、良性重入及事件顺序等提示保留在原始报告中。"
              "映射后的类别较宽，同一类别包含静态规则覆盖不到的缺陷。宏平均只计该子集有标注的类别。", "",
              "历史报告只纳入扫描成功、归档源码与当前源码逐字节相同的记录，单独列表。各表内可横向比较，各表之间的样本组成可能不同。", "",
              "模型按验证成绩选择。SolidiFI 的 807 个注入位置中有 795 个与训练数据共享模板。"
              "独立安全合约集尚未就绪，每份安全合约的误报数待测。冻结测试集留待最终评测。", "",
              "用 python score_a6.py 可离线重新评分。重新扫描用 python run_a6.py --slither <Slither 可执行文件> "
              "--compilers <编译器目录>，版本子目录内放 solc.exe。各合约版本、编译状态和失败原因为 scans.json 所列。"]
    (OUT / "report.md").write_text("\n".join(notes)+"\n", encoding="utf8")


if __name__ == "__main__":
    main()
