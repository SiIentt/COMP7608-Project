"""Score raw model responses on the frozen A4 detection benchmark (CPU only)."""
import argparse
import hashlib
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

FROZEN = Path(__file__).resolve().parent / "data/frozen/a4-v1"
CATEGORIES = (
    "access_control", "arithmetic", "bad_randomness", "denial_of_service",
    "front_running", "other", "reentrancy", "short_addresses", "time_manipulation",
    "unchecked_low_level_calls",
)
TOLERANCE = 3


def read_jsonl(path):
    with path.open(encoding="utf-8-sig") as stream:
        for n, line in enumerate(stream, 1):
            if line.strip():
                try:
                    row = json.loads(line)
                except ValueError as exc:
                    raise ValueError(f"{path.name}, line {n}: invalid JSONL envelope") from exc
                if not isinstance(row, dict) or not isinstance(row.get("window_id"), str):
                    raise ValueError(f"{path.name}, line {n}: missing string window_id")
                yield row


def load_gold(split, pilot):
    path = FROZEN / f"{split}.jsonl"
    sums = dict(line.split("  ", 1)[::-1] for line in (FROZEN/"SHA256SUMS").read_text().splitlines())
    if hashlib.sha256(path.read_bytes()).hexdigest() != sums[path.name]:
        raise ValueError("A4 split fingerprint mismatch")
    rows = list(read_jsonl(path))
    if pilot:
        buckets = defaultdict(list)
        for r in rows:
            buckets[r["source"], r["label_status"]].append(r)
        rows = []
        for key in sorted(buckets):
            ordered = sorted(buckets[key], key=lambda r: hashlib.sha256(
                ("a5-pilot-7608:" + r["window_id"]).encode()).digest())
            if len(ordered) < 5:
                raise ValueError(f"Insufficient pilot support in {key}")
            rows.extend(ordered[:5])
        if len(rows) != 20:
            raise ValueError("Expected four pilot strata")
    return rows


def parse_response(raw):
    def invalid_constant(token):
        raise ValueError(f"Non-JSON numeric constant: {token}")

    try:
        items = json.loads(raw, parse_constant=invalid_constant)
    except (ValueError, TypeError, RecursionError):
        return "invalid_json", []
    if not isinstance(items, list):
        return "invalid_schema", []
    for item in items:
        if not (isinstance(item, list) and len(item) == 3 and item[0] in CATEGORIES
                and type(item[1]) is int and type(item[2]) is int and 1 <= item[1] <= item[2]):
            return "invalid_schema", []
    return "valid", [tuple(item) for item in items]


def gap(left, right):
    return max(0, left[0] - right[1], right[0] - left[1])


def location_matches(predicted, expected):
    """Maximum one-to-one overlap matching within one contract and category."""
    truth = sorted(expected)
    edges = [[i for i, target in enumerate(truth) if gap(p, target) <= TOLERANCE]
             for p in sorted(predicted)]
    owners = {}

    def assign(candidate, seen):
        for i in edges[candidate]:
            if i in seen:
                continue
            seen.add(i)
            if i not in owners or assign(owners[i], seen):
                owners[i] = candidate
                return True
        return False

    for j in range(len(edges)):
        assign(j, set())
    return len(owners)


def ratio(a, b):
    return a / b if b else None


def score(rows, predictions):
    gold, observed, localized = defaultdict(set), defaultdict(set), defaultdict(set)
    states = Counter()
    contracts, groups = set(), set()
    support_groups = defaultdict(set)
    out_of_window = 0
    costs = defaultdict(list)
    failures = []
    for r in rows:
        wid, cid = r["window_id"], r["contract_id"]
        contracts.add(cid)
        groups.add(r["split_unit"])
        for cat, a, b in r["findings"]:
            gold[cid, cat].add((a, b))
            support_groups[cat].add(r["split_unit"])
        result = predictions.get(wid)
        if result is None:
            status, items = "missing", []
        else:
            for key in ("input_tokens", "output_tokens", "elapsed_seconds"):
                if key in result:
                    v = result[key]
                    valid_type = type(v) in (int,float) if key == "elapsed_seconds" else type(v) is int
                    if not valid_type or v < 0 or not math.isfinite(v):
                        raise ValueError(f"Invalid {key} for {wid}")
                    costs[key].append(v)
            if result.get("error"):
                status = "compile_error" if result.get("error_type") == "compile" else "run_error"
                items = []
            elif not isinstance(result.get("response"), str):
                raise ValueError(f"{wid}: supply raw response as a string, or a nonempty error")
            else:
                status, items = parse_response(result["response"])
        states[status] += 1
        if status != "valid":
            failures.append((wid, status))
        for cat, a, b in set(items):
            observed[cid, cat].add((a, b))
            if r["start_line"] <= a <= b <= r["end_line"]:
                localized[cid, cat].add((a, b))
            else:
                out_of_window += 1
    classes = {}
    for cat in CATEGORIES:
        exp = {cid for cid,c in gold if c == cat}
        got = {cid for cid,c in observed if c == cat}
        tp = len(exp & got)
        classes[cat] = dict(contracts=len(exp), groups=len(support_groups[cat]), tp=tp,
                            fp=len(got-exp), fn=len(exp-got), precision=ratio(tp,len(got)),
                            recall=ratio(tp,len(exp)), f1=ratio(2*tp, len(got)+len(exp)))
    supported = [v["f1"] for v in classes.values() if v["contracts"]]
    count = sum(len(v) for v in gold.values())
    matches = sum(location_matches(localized.get(k, ()), v) for k,v in gold.items())
    return dict(windows=len(rows), contracts=len(contracts), groups=len(groups), states=states,
                valid=ratio(states["valid"], len(rows)), classes=classes, macro_classes=len(supported),
                macro_f1=ratio(sum(supported),len(supported)), matched=matches, targets=count,
                hit_rate=ratio(matches,count), out_of_window=out_of_window, failures=failures,
                costs={k:dict(total=sum(v), measured=len(v)) for k,v in costs.items()})


def grouped(rows, predictions):
    return {"all":score(rows,predictions),
            **{s:score([r for r in rows if r["source"] == s],predictions)
               for s in sorted({r["source"] for r in rows})}}


def percent(value):
    return "—" if value is None else f"{value:.2%}"


SUMMARY = ["| 场景 | 来源 | 窗口 | 合约 / 基础组 | 格式有效 / 预期窗口¹ | 合约级 macro-F1（类别数） | 定位命中 / 真值（±3 行） |",
           "|---|---|---:|---:|---:|---:|---:|"]


def summary_line(name, source, d):
    return (f"| {name} | {source} | {d['windows']} | {d['contracts']} / {d['groups']} | "
            f"{d['states']['valid']}/{d['windows']} · {percent(d['valid'])} | "
            f"{percent(d['macro_f1'])} ({d['macro_classes']}) | "
            f"{d['matched']}/{d['targets']} · {percent(d['hit_rate'])} |")


def report(name, results):
    lines = [f"# A5 检测评分 · {name}", "", *SUMMARY]
    for source,d in results.items():
        lines.append(summary_line("预测",source,d))
    lines.extend(["", "¹ 分母含缺失、执行失败和解析失败的窗口。", "",
                  "| 来源 | 类别 | 正例合约 / 基础组 | TP | FP | FN | P | R | F1 |",
                  "|---|---|---:|---:|---:|---:|---:|---:|---:|"])
    for source,d in results.items():
        for cat,v in d["classes"].items():
            lines.append(f"| {source} | {cat} | {v['contracts']} / {v['groups']} | {v['tp']} | "
                         f"{v['fp']} | {v['fn']} | {percent(v['precision'])} | "
                         f"{percent(v['recall'])} | {percent(v['f1'])} |")
    total = results["all"]
    lines.extend(["", "## 运行记录", "",
                  f"格式与执行状态：{json.dumps(total['states'],sort_keys=True)}。",
                  f"格式有效但越过目标窗口的预测区间出现 {total['out_of_window']} 次。", "",
                  "| 成本字段 | 已测窗口 / 总窗口 | 已测合计 | 每合约均值（全覆盖时） |",
                  "|---|---:|---:|---:|"])
    for key in ("input_tokens","output_tokens","elapsed_seconds"):
        cost = total["costs"].get(key,{})
        n = cost.get("measured",0)
        avg = f"{cost['total']/total['contracts']:.2f}" if n == total["windows"] else "—"
        lines.append(f"| {key} | {n}/{total['windows']} | {cost.get('total','—')} | {avg} |")
    if total["failures"]:
        lines.extend(["", "### 未产生有效输出的窗口", ""])
        lines.extend(f"- `{wid}` · {state}" for wid,state in total["failures"])
    return "\n".join(lines) + "\n"


def acceptance(rows):
    oracle = {r["window_id"]:{"response":json.dumps(r["findings"])} for r in rows}
    exact = grouped(rows,oracle)
    if any(d[k] != 1 for d in exact.values() for k in ("valid","macro_f1","hit_rate")):
        raise ValueError("Oracle regression")
    # Move one unique reference to a valid source line away from all gold ranges.
    refs = Counter((r["contract_id"],*f) for r in rows for f in r["findings"])
    for r in rows:
        if len(r["findings"]) != 1:
            continue
        cat,a,b = r["findings"][0]
        if refs[r["contract_id"],cat,a,b] != 1:
            continue
        targets = [(x,y) for cid,c,x,y in refs if cid == r["contract_id"] and c == cat]
        line = next((i for i in range(r["start_line"], r["end_line"]+1)
                     if all(gap((i,i),v)>TOLERANCE for v in targets)),None)
        if line is not None:
            break
    else:
        raise ValueError("Could not construct an in-window shift on this split")
    wid = r["window_id"]
    moved = grouped(rows,dict(oracle, **{wid:{"response":json.dumps([[cat,line,line]])}}))
    invalid = grouped(rows,dict(oracle, **{wid:{"response":"[invalid"}}))
    if not (moved["all"]["macro_f1"] == 1 and moved["all"]["matched"] == exact["all"]["matched"]-1
            and moved["all"]["out_of_window"] == 0 and invalid["all"]["states"]["invalid_json"] == 1
            and invalid["all"]["states"]["valid"] == len(rows)-1):
        raise ValueError("Shifted-line or invalid-JSON regression")
    lines = ["# A5 本机验收 · a4-v1 验证集", "",
             "以下三组输出由标准答案和受控改动生成，用来验证评分程序。", "", *SUMMARY]
    for label,result in [("标准答案回放",exact),("一处有效区间内错行",moved),("一条非法 JSON",invalid)]:
        lines.extend(summary_line(label,s,d) for s,d in result.items())
    lines.extend(["", "¹ 分母为全部预期窗口。",
                  f"改动窗口为 `{wid}`。错行用例将 {a}–{b} 改为 {line}–{line}，保留类别；非法 JSON 用例替换同一条回复。"])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--predictions",type=Path)
    mode.add_argument("--self-test",action="store_true")
    mode.add_argument("--export-inputs",action="store_true")
    parser.add_argument("--pilot",action="store_true",help="Select 5 validation windows per source and label status")
    parser.add_argument("--split",choices=("validation","test"),default="validation")
    parser.add_argument("--out",type=Path,help="UTF-8 Markdown report or JSONL model inputs")
    args = parser.parse_args()
    if (args.pilot or args.self_test) and args.split != "validation":
        parser.error("Pilot and self-test use validation only")
    if args.self_test and args.pilot:
        parser.error("Self-test uses the full validation split")
    rows = load_gold(args.split,args.pilot)
    if args.self_test:
        text = acceptance(rows)
    elif args.export_inputs:
        text = "".join(json.dumps(dict(window_id=r["window_id"],messages=r["messages"][:2]),
                                  ensure_ascii=False)+"\n" for r in rows)
    else:
        predictions = {}
        ids = {r["window_id"] for r in rows}
        for p in read_jsonl(args.predictions):
            wid = p["window_id"]
            if wid in predictions or wid not in ids:
                raise ValueError(f"Duplicate or unexpected window_id: {wid}")
            predictions[wid] = p
        text = report("a4-v1 / "+args.split+(" / pilot-20" if args.pilot else ""),
                      grouped(rows,predictions))
    if args.out:
        target = args.out.resolve()
        if target.is_relative_to(FROZEN.resolve()) or (args.predictions and target == args.predictions.resolve()):
            parser.error("Output would overwrite frozen data or input predictions")
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text(text,encoding="utf-8")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(text)


if __name__ == "__main__":
    try:
        main()
    except (ValueError,OSError) as exc:
        sys.exit(str(exc))
