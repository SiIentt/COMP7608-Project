"""Build the versioned two-source A4 benchmark, or verify it without modifying it."""
import argparse
import csv
import hashlib
import io
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
INPUT = DATA / "interim/windows_7b.jsonl"
MANIFEST = DATA / "interim/contracts.csv"
SMART = DATA / "raw/smartbugs-curated/vulnerabilities.json"
OUT = DATA / "frozen/a4-v1"
SEED = 7608
SHARES = {"train": .7, "validation": .1, "test": .2}
ADDRESS = re.compile(r"^https?://(?:www\.)?etherscan\.io/address/(0x[0-9a-f]{40})(?:[/?#]|$)", re.I)
TOKEN = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|0[xX][\da-fA-F_]+|(?:\d[\d_]*(?:\.\d[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d[\d_]*)?|[A-Za-z_$][\w$]*|>>=|<<=|\*\*|\+\+|--|&&|\|\||=>|:=|<<|>>|[+*/%&|^!<>=-]=|\S""")
ALIAS = re.compile(r"id\d+")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf8").splitlines()]


def emit(path, text):
    path.write_bytes(text.encode("utf8"))


def dump(path, obj):
    emit(path, json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n")


def csv_file(path, header, rows):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    emit(path, stream.getvalue())


def normalized(text):
    names = {}
    tokens = []
    for token in TOKEN.findall(text):
        if ALIAS.fullmatch(token):
            token = names.setdefault(token, f"id{len(names)}")
        tokens.append(token)
    return tokens


def near_pairs(texts):
    """Exact 8-gram set Jaccard >= 4/5, using a necessary prefix-overlap filter."""
    gram_ids, docs = {}, []
    for text in texts:
        tokens = normalized(text)
        grams = {tuple(tokens[i:i+8]) for i in range(len(tokens)-7)} or {tuple(tokens)}
        docs.append({gram_ids.setdefault(g, len(gram_ids)) for g in grams})
    df = Counter(g for doc in docs for g in doc)
    index = defaultdict(list)
    for i in sorted(range(len(docs)), key=lambda k: (len(docs[k]), k)):
        doc = docs[i]
        smallest = (4*len(doc)+4)//5
        prefix = sorted(doc, key=lambda g: (df[g], g))[:len(doc)-smallest+1]
        for j in sorted({j for g in prefix for j in index[g]}):
            other = docs[j]
            if len(other) >= smallest and 9*len(doc & other) >= 4*(len(doc)+len(other)):
                yield j, i
        for g in prefix:
            index[g].append(i)


def make_groups(contracts, windows, upstream):
    units = {r["split_unit"] for r in contracts}
    parent = {u:u for u in units}

    def root(u):
        while parent[u] != u:
            parent[u] = parent[parent[u]]
            u = parent[u]
        return u

    def join(a, b):
        a, b = sorted((root(a), root(b)))
        parent[b] = a

    seen, addresses = {}, {}
    for r in contracts:
        cid, unit = r["contract_id"], r["split_unit"]
        keys = [("source", r["source_hash"])]
        if r["source"] == "smartbugs":
            url = upstream["dataset/" + cid.removeprefix("sb:")]["source"]
            address = ADDRESS.match(url)
            if address:
                addresses[cid] = address[1].lower()
                keys.append(("mainnet_address", addresses[cid]))
        for key in keys:
            join(unit, seen.setdefault(key, unit))
    lines = defaultdict(dict)
    for r in windows:
        lines[r["contract_id"]].update(enumerate(r["text"].split("\n"), r["start_line"]))
    full = ["\n".join(v for _,v in sorted(lines[r["contract_id"]].items())) for r in contracts]
    near_count = 0
    for a,b in near_pairs(full):
        ua, ub = contracts[a]["split_unit"], contracts[b]["split_unit"]
        if ua != ub:
            near_count += 1
            join(ua, ub)
    return {u:root(u) for u in sorted(units)}, addresses, near_count


def assign(groups, contracts, candidates):
    features = defaultdict(Counter)
    for unit, cluster in groups.items():
        features[cluster]["units"] += 1
        features[cluster]["source:" + unit.split(":")[0]] += 1
    for unit, category in {(r["split_unit"],r["category"]) for r in contracts if r["source"] != "solidifi_original"}:
        features[groups[unit]]["category:" + category] += 1
    for r in candidates:
        features[groups[r["split_unit"]]][r["label_status"]] += 1
    totals = sum(features.values(), Counter())
    caps = {s:int(len(groups)*p) for s,p in SHARES.items()}
    for s in sorted(SHARES, key=lambda s:len(groups)*SHARES[s]-caps[s], reverse=True)[:len(groups)-sum(caps.values())]:
        caps[s] += 1
    rng = random.Random(SEED)
    order = sorted(features)
    rng.shuffle(order)
    order.sort(key=lambda c: (features[c]["units"], features[c]["positive"]), reverse=True)
    filled = {s:Counter() for s in SHARES}
    assigned = {}
    for cluster in order:
        feature = features[cluster]
        allowed = [s for s in SHARES if filled[s]["units"]+feature["units"] <= caps[s]]
        if not allowed:
            raise ValueError("Clone-cluster sizes prevent the requested group quota")
        def delta(s):
            cost = 0.
            for key, n in sorted(feature.items()):
                want = SHARES[s]*totals[key]
                before = filled[s][key]-want
                cost += ((before+n)**2-before**2)/max(want,1)
            return cost
        selected = min(allowed, key=delta)
        filled[selected].update(feature)
        assigned[cluster] = selected
    return {u:assigned[c] for u,c in groups.items()}


def build(directory):
    windows = jsonl(INPUT)
    upstream_report = json.loads((INPUT.parent/"windows_summary_7b.json").read_text(encoding="utf8"))
    if sha(INPUT) != upstream_report["windows_sha256"]:
        raise ValueError("A3 fingerprint mismatch")
    with MANIFEST.open(encoding="utf8",newline="") as f:
        contracts = list(csv.DictReader(f))
    upstream = {r["path"]:r for r in json.loads(SMART.read_text(encoding="utf8"))}
    rows = [r for r in windows if r["training_candidate"]]
    groups, addresses, n_full = make_groups(contracts, windows, upstream)
    assignment = assign(groups, contracts, rows)
    splits = [assignment[r["split_unit"]] for r in rows]
    ids = [f'{r["contract_id"]}@{r["start_line"]}-{r["end_line"]}' for r in rows]
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate A3 window identifiers")
    # Text-only comparisons ignore labels, absolute line numbers, and chat boilerplate.
    edges = set()
    for key in ("body","with_context"):
        texts = [r["text"] if key == "body" else r["context"]+"\n"+r["text"] for r in rows]
        edges.update((min(a,b),max(a,b)) for a,b in near_pairs(texts) if splits[a] != splits[b])
    neighbors = defaultdict(set)
    for a,b in edges:
        neighbors[a].add(b)
        neighbors[b].add(a)
    kept, excluded = set(), {}
    for split in ("test","validation","train"):
        for i,s in enumerate(splits):
            if s == split:
                collisions = neighbors[i] & kept
                if collisions:
                    excluded[i] = sorted(ids[j] for j in collisions)
                else:
                    kept.add(i)
    if any(a in kept and b in kept for a,b in edges):
        raise ValueError("Cross-split near duplicate survived")
    csv_file(directory/"contracts.csv", ["contract_id","source","source_hash","split_unit","cluster","split","ethereum_address"],
             [(r["contract_id"], r["source"],r["source_hash"],r["split_unit"],groups[r["split_unit"]],
               assignment[r["split_unit"]],addresses.get(r["contract_id"],"")) for r in contracts])
    csv_file(directory/"excluded.csv", ["window_id","split_unit","assigned_split","retained_conflicts"],
             [(ids[i],rows[i]["split_unit"],splits[i],json.dumps(v)) for i,v in sorted(excluded.items())])
    stats, templates = {}, {}
    marks = {}
    for split in SHARES:
        indices = [i for i in sorted(kept) if splits[i] == split]
        if not indices:
            raise ValueError(f"Empty {split}")
        selected = [rows[i] for i in indices]
        emit(directory/f"{split}.jsonl","".join(json.dumps(dict(window_id=ids[i],**rows[i]),ensure_ascii=False,separators=(",",":"))+"\n" for i in indices))
        category_units = defaultdict(set)
        found, template_marks = set(), {}
        for r in selected:
            for f in r["findings"]:
                found.add((r["contract_id"],*f))
                category_units[f[0]].add(r["split_unit"])
            for f,t in zip(r["findings"],r["finding_template_ids"]):
                template_marks[(r["contract_id"],*f)] = t
        templates[split] = set(template_marks.values())
        marks[split] = template_marks
        stats[split] = dict(groups=sum(s==split for s in assignment.values()),
                            represented_groups=len({r["split_unit"] for r in selected}),
                            candidates=splits.count(split), windows=len(indices),labels=Counter(r["label_status"] for r in selected),
                            sources=Counter(r["source"] for r in selected), unique_findings=len(found),
                            class_support_groups={c:len(v) for c,v in category_units.items()},
                            classes_unique_findings=Counter(f[1] for f in found))
    for split in ("validation","test"):
        stats[split]["injection_templates"] = len(templates[split])
        stats[split]["injection_templates_seen_in_train"] = len(templates[split] & templates["train"])
        stats[split]["unique_injections"] = len(marks[split])
        stats[split]["unique_injections_with_template_seen_in_train"] = sum(t in templates["train"] for t in marks[split].values())
    report = dict(version=OUT.name,seed=SEED,input_sha256={p.name:sha(p) for p in (INPUT,MANIFEST,SMART)},
                  a2_records=len(contracts), a3_windows=len(windows), candidates=len(rows),excluded=len(excluded),
                  split_units=len(groups),clusters=len(set(groups.values())),largest_cluster=max(Counter(groups.values()).values()),
                  upstream_address_records=len(addresses),known_addresses=len(set(addresses.values())),
                  whole_contract_near_pairs_across_units=n_full, cross_window_pairs_before=len(edges),
                  cross_window_pairs_after=0, splits=stats, temporal_2025="pending", verified_safe_100="pending")
    dump(directory/"audit.json",report)
    lines = [f"| {s} | {d['groups']} | {d['represented_groups']} | {d['candidates']} | {d['windows']} | {d['labels']['positive']} | {d['labels']['no_recorded_finding']} |" for s,d in stats.items()]
    emit(directory/"DATA_CARD.md", f"""# A4 主基准 {OUT.name}

输入为 A3 7b-v2 的 {len(rows)} 个监督候选。冻结后通过 SHA-256 追踪内容，修订时创建新版本。

| 集合 | 分配合约组 | 有保留窗口的组 | 过滤前窗口 | 保留窗口 | 含标注 | 无记录标注 |
|---|---:|---:|---:|---:|---:|---:|
"""+"\n".join(lines)+f"""

按合约组以 70/10/20 为目标，近似源码、相同源码哈希及上游明确给出的同一主网地址先聚类。{len(groups)} 组形成 {len(set(groups.values()))} 个簇。{len(addresses)} 条源记录有可识别的主网地址；其余使用基准分组与源码检查。固定种子 {SEED}，分配时兼顾来源、类别和正负窗口数。

全合约、窗口正文及正文加参考区均检查 Solidity 词元的连续 8-gram 集合。先按出现顺序统一窗口内标识符编号，再以 Jaccard ≥ 0.80 判近重复。少于 8 个词元时比较完整序列。跨集合窗口冲突优先保留测试、其次验证、最后训练。过滤前有 {len(edges)} 对冲突，移除 {len(excluded)} 个窗口后为 0。excluded.csv 记录对应窗口和保留侧冲突。集合内部允许重叠，评测按合约及原始位置合并。该阈值不能排除较短的代码复用或同模板注入。

audit.json 提供每类实际分母和模板交叉统计。正例来自上游已记录标注；空答案只表示未记录。测试或验证时仅将 messages 的 system 和 user 消息送入模型，assistant 内容、findings 及模板元数据用作评分。按 SmartBugs 和 SolidiFI 分开报告。

该冻结版本包含 SmartBugs Curated 与 SolidiFI 两个公开基准；已审计安全合约误报抑制评测（Safe-100）另见独立结果集，带链上部署时间戳的年度时间留出集作为后续扩展方向。评测以实际链上部署时间戳为准（不以文件修改日期替代），并区分“未记录缺陷窗口”与“已审计安全合约”。
""")
    files = sorted(directory.iterdir())
    emit(directory/"SHA256SUMS","".join(f"{sha(p)}  {p.name}\n" for p in files))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-only",action="store_true")
    args = parser.parse_args()
    if args.verify_only and not OUT.is_dir():
        parser.error("Frozen release does not exist")
    if not args.verify_only and OUT.exists():
        parser.error("Release already exists. Use --verify-only or create a new version.")
    OUT.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=OUT.parent) as tmp:
        stage = Path(tmp)/OUT.name
        stage.mkdir()
        report = build(stage)
        if args.verify_only:
            if {p.name for p in stage.iterdir()} != {p.name for p in OUT.iterdir()} or any(
                    sha(p) != sha(OUT/p.name) for p in stage.iterdir()):
                raise ValueError("Frozen files differ from a deterministic rebuild")
        else:
            stage.rename(OUT)
    print(json.dumps(report,indent=2))


if __name__ == "__main__":
    main()
