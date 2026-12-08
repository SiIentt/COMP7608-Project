"""Re-score archived Mythril reports on frozen validation windows. CPU only."""
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from eval_a5 import load_gold, location_matches, parse_response, percent, read_jsonl, score

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
RAW = ROOT / "data/raw"
ARCHIVE = RAW / "SolidiFI-benchmark/results/Mythril/analyzed_buggy_contracts"
OUT = RESULTS / "a7"
EMPTY = "The analysis was completed successfully. No issues were detected."
HEADING = re.compile(r"^==== ([^\n=]+) ====[ \t]*$", re.M)
RULES = {
    ("101", "Integer Overflow"): "arithmetic",
    ("101", "Integer Underflow"): "arithmetic",
    ("104", "Unchecked Call Return Value"): "unchecked_low_level_calls",
    ("105", "Unprotected Ether Withdrawal"): "access_control",
    ("107", "State change after external call"): "reentrancy",
    ("107", "External Call To User-Supplied Address"): "reentrancy",
    ("107", "External Call To Fixed Address"): "reentrancy",
    ("111", "Use of tx.origin"): "access_control",
    ("116", "Dependence on predictable environment variable"): "time_manipulation",
}


def digest(content):
    return hashlib.sha256(content).hexdigest()


def parse_archive(text, filename, lines):
    if text.strip() == EMPTY:
        return "explicit_zero", []
    if re.search(r"^(Traceback |Error:|Timeout|Timed out|Killed\b)", text, re.M | re.I):
        return "execution_error", []
    blocks = HEADING.split(text)
    if len(blocks) == 1 or blocks[0].strip():
        return "unrecognized_report", []
    issues = []
    for title, block in zip(blocks[1::2], blocks[2::2]):
        ids = re.findall(r"^SWC ID: (\d+)$", block, re.M)
        if len(ids) != 1 or not re.search(r"^Severity: \S+", block, re.M):
            return "incomplete_record", []
        category = RULES.get((ids[0], title))
        if ids[0] == "116" and "block.timestamp environment variable" not in block.split("In file:")[0]:
            category = None
        issue = dict(swc=ids[0], title=title, category=category)
        locations = re.findall(r"^In file: (.+):(\d+)[ \t]*\n[ \t]*\n([^\n]+)", block, re.M)
        if len(locations) == 1:
            name, n, excerpt = locations[0]
            n = int(n)
            if name == filename and 1 <= n <= len(lines) and excerpt.strip() and excerpt.strip() in lines[n-1]:
                issue["line"] = n
        issues.append(issue)
    return "reported_alerts", issues


def collect(rows):
    contracts = defaultdict(list)
    for r in rows:
        if r["raw_line_ranges"] != [[r["start_line"], r["end_line"]]]:
            raise ValueError("Raw-to-window line translation required")
        contracts[r["contract_id"]].append(r)
    ledger, predictions = [], {}
    for cid, windows in contracts.items():
        r = windows[0]
        source = RAW / r["source_path"]
        rec = dict(contract_id=cid, source=r["source"], source_path=r["source_path"], windows=len(windows))
        ledger.append(rec)
        rec["state"] = "outside_archive"
        if r["source"] != "solidifi":
            continue
        rec["family"] = source.parent.name
        copy = ARCHIVE / rec["family"] / source.name
        report = copy.parent / "results" / (copy.name + ".txt")
        if not report.is_file():
            rec["state"] = "missing_report"
            continue
        raw = source.read_bytes()
        if not copy.is_file() or raw != copy.read_bytes():
            rec["state"] = "source_mismatch"
            continue
        rec["source_sha256"] = digest(raw)
        data = report.read_bytes()
        rec.update(report=str(report.relative_to(ROOT).as_posix()), report_sha256=digest(data))
        state, issues = parse_archive(data.decode("utf-8-sig").replace("\r\n", "\n"), source.name,
                                      raw.decode("utf-8-sig").splitlines())
        rec.update(state=state, alerts=issues)
        if state not in {"explicit_zero", "reported_alerts"}:
            continue
        by_window = defaultdict(set)
        for issue in issues:
            if not issue["category"] or "line" not in issue:
                continue
            n = issue["line"]
            for window in windows:
                if window["start_line"] <= n <= window["end_line"]:
                    by_window[window["window_id"]].add((issue["category"], n, n))
                    issue["visible"] = True
        for window in windows:
            wid = window["window_id"]
            predictions[wid] = dict(window_id=wid, response=json.dumps(sorted(by_window[wid])))
    return ledger, predictions


def indexed(path):
    records = list(read_jsonl(path))
    out = {r["window_id"]: r for r in records}
    if len(out) != len(records):
        raise ValueError(f"Duplicate window IDs in {path}")
    return out


def locations_by_category(rows, responses):
    truth, pred = defaultdict(set), defaultdict(set)
    for r in rows:
        for c, a, b in r["findings"]:
            truth[r["contract_id"], c].add((a, b))
        _, items = parse_response(responses[r["window_id"]]["response"])
        for c, a, b in items:
            if r["start_line"] <= a <= b <= r["end_line"]:
                pred[r["contract_id"], c].add((a, b))
    matched, targets = Counter(), Counter()
    for key, spans in truth.items():
        matched[key[1]] += location_matches(pred[key], spans)
        targets[key[1]] += len(spans)
    return matched, targets


def main():
    rows = load_gold("validation", False)
    ledger, mythril = collect(rows)
    slither = indexed(RESULTS / "a6/local-predictions.jsonl")
    models = {"7B 底座": indexed(RESULTS / "base-validation.jsonl"),
              "第 1 轮微调": indexed(RESULTS / "epoch1-validation.jsonl")}
    for model in models.values():
        if set(model) != {r["window_id"] for r in rows}:
            raise ValueError("Model prediction coverage mismatch")
    selected = [r for r in rows if r["window_id"] in mythril and r["window_id"] in slither]
    if not selected:
        raise ValueError("No common windows")
    methods = {"Mythril 历史报告": mythril, "Slither 本机扫描": slither, **models}
    coverage = Counter(r["state"] for r in ledger)
    issues = [i for r in ledger for i in r.get("alerts", [])]
    families = Counter(r["family"] for r in ledger if r["state"] in {"reported_alerts", "explicit_zero"})
    sample = f"{len(selected)} 个窗口、{len({r['contract_id'] for r in selected})} 份合约记录、{len({r['split_unit'] for r in selected})} 个基础合约"
    report = ["# A7 · Mythril 历史基线", "",
              f"四种方法的共同验证子集为 {sample}，全部属于 SolidiFI。", "",
              "## 报告来源与覆盖", "",
              "SolidiFI 作者在 ISSTA 2020 实验中使用 Mythril 0.21.20，每次分析限时 15 分钟，超时保留已发现的告警。"
              "此处复算归档输出。单份带告警的文本没有完整运行时长或退出状态。"
              "[原论文实验设置](https://www.asemghaleb.com/assets/pdf/issta20.pdf) · "
              "[归档版本](https://github.com/smartbugs/SolidiFI-benchmark/tree/4b0573e1b3f7031396de6f48f7f3e7380222ad3a/results/Mythril)", "",
              f"归档目录含 {sum(1 for _ in ARCHIVE.glob('*/results/*.txt'))} 份报告。"
              f"冻结验证集有 {len(ledger)} 份记录，按源码逐字节核对后，{coverage['reported_alerts']} 份有告警，"
              f"{coverage['explicit_zero']} 份明确记录扫描完成且零告警。"
              f"缺报告 {coverage['missing_report']} 份，非归档来源 {coverage['outside_archive']} 份，"
              f"源码不符 {coverage['source_mismatch']} 份，出现显式运行错误 {coverage['execution_error']} 份，"
              f"无法解析 {coverage['unrecognized_report']+coverage['incomplete_record']} 份。"
              "零告警样本照常计分，缺失和失败单列。", "",
              "纳入的原始注入类型（合约数）：" + "、".join(f"{k}（{v}）" for k,v in sorted(families.items())) + "。", "",
              "## 四种方法的同批比较", "",
              "| 方法 | 合约级类别 macro-F1 | 定位命中 / 标注 | 定位命中率 |",
              "|---|---:|---:|---:|"]
    scores, breakdown = {}, {}
    for method, responses in methods.items():
        metric = score(selected, responses)
        scores[method] = metric
        matched, targets = locations_by_category(selected, responses)
        if sum(matched.values()) != metric["matched"] or sum(targets.values()) != metric["targets"]:
            raise ValueError("Per-category reconciliation failed")
        breakdown[method] = matched
        report.append(f"| {method} | {percent(metric['macro_f1'])} | {metric['matched']}/{metric['targets']} | {percent(metric['hit_rate'])} |")
    report += ["", "| 标注类别 | 标注位置 | " + " | ".join(methods) + " |",
               "|---|---:|" + "---:|" * len(methods)]
    for cat, n in sorted(targets.items()):
        report.append(f"| {cat} | {n} | " + " | ".join(str(m[cat]) for m in breakdown.values()) + " |")
    report += ["", "## 评分口径", "",
               f"纳入的归档报告共有 {len(issues)} 条原始告警，{sum('line' in i for i in issues)} 条的原始文件名、行号和引用片段核对通过，"
               f"{sum(i['category'] is not None for i in issues)} 条有对应类别，其中 {sum(bool(i.get('visible')) for i in issues)} 条落在验证窗口内。"
               "告警取报告给出的起始行，窗口合并后按合约、类别和位置去重，沿用 A5 的 ±3 行一对一匹配。"
               "类别 F1 仅在本子集有标注的类别上取宏平均。", "",
               "按报告标题和 SWC 编号映射类别。105 未授权提款归入访问控制；104 未检查返回值归入未检查调用。"
               "107 按历史基准计入重入风险，含外部调用提示；116 仅在报告明确指出 block.timestamp 时计入时间依赖。"
               "110 异常状态与 124 任意存储写入保留为未映射。实际规则见 [评分脚本](../../score_a7.py)。", "",
               "六种注入类型映射到五种评分类别，Unchecked-Send 与 Unhandled-Exceptions 共用一类。"
               "总表中的 Slither 使用 A6 本机扫描结果。工具可读整份源码，模型使用冻结窗口。"
               "样本限于共享少数基础合约的注入变体，训练和验证之间存在重复注入模板。"
               "这些得分衡量已标注缺陷的检出与定位，在新合约上的误报和漏报仍需独立评估。", "",
               "在项目目录运行 `python score_a7.py` 即可用本机现有文件复算。"]
    OUT.mkdir(parents=True, exist_ok=True)
    for name, obj in [("audit.json", ledger), ("scores.json", scores)]:
        (OUT / name).write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf8")
    with (OUT / "mythril-predictions.jsonl").open("w", encoding="utf8") as f:
        for r in rows:
            if r["window_id"] in mythril:
                f.write(json.dumps(mythril[r["window_id"]])+"\n")
    (OUT / "report.md").write_text("\n".join(report)+"\n", encoding="utf8")
    print(sample)


if __name__ == "__main__":
    main()
