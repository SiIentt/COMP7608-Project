"""Build or independently re-read and verify the A3 7B window file. Lines are 1-based."""
import argparse
import csv
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

from transformers import AutoTokenizer

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data/raw"
INTERIM = ROOT / "data/interim"
OUTPUT = INTERIM / "windows_7b.jsonl"
REPORT = INTERIM / "windows_summary_7b.json"
DEFAULT_TOKENIZER = Path(os.environ["TRACE_TOKENIZER"]) if os.environ.get("TRACE_TOKENIZER") else None
# Observed on the training server's Qwen2.5-Coder-7B-Instruct snapshot.
FILES = {
    "tokenizer.json": "c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539",
    "tokenizer_config.json": "959e7f1d9a1b7641a6d6ce05ca97b75c7894fcb66cbe5a040406458fb1128ee4",
    "merges.txt": "599bab54075088774b1733fde865d5bd747cbcc7a547c5bc12610e874e26f5e3",
    "vocab.json": "ca10d7e9fb3ed18575dd1e277a2579c16d108e32f27439684afa0e10b1440910",
}
NORMAL, LONG, ANSWER, AUG, LIMIT = 1500, 3000, 600, 75, 4096
STRING = r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
IDENT = r"[A-Za-z_$][A-Za-z0-9_$]*"
NUMBER = r"(?:0[xX][\da-fA-F_]+|(?:\d[\d_]*(?:\.\d[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d[\d_]*)?)"
LEX = re.compile(rf"{STRING}|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|{NUMBER}|{IDENT}")
WORD = re.compile(IDENT)
ALIAS = re.compile(r"\bid\d+\b")
LEGACY_ALIAS = re.compile(r"\bsymbol_\d+\b")
# Retain language syntax, global/builtin members, units and assembly operations.
# Apply the same name policy to every other identifier in every source.
PRESERVED = set("""
_ abstract address after alias anonymous apply as assembly auto bool break byte bytes
calldata case catch constant constructor continue contract copyof default define
delete do else emit enum error event external fallback false final fixed for from
function if immutable implements import in indexed inline interface internal is let
library mapping match memory modifier new null of override partial payable pragma
private promise public pure receive reference relocatable return returns sealed
sizeof static storage string struct supports switch this throw true try type
typedef typeof ufixed unchecked using var view virtual while leave transient
solidity experimental ABIEncoderV2 abicoder v1 v2 unicode hex
wei gwei szabo finney ether seconds minutes hours days weeks years
abi addmod assert block blockhash coinbase difficulty prevrandao gaslimit number
timestamp basefee blobbasefee chainid gasleft keccak256 msg data sender sig value
gas now require revert ripemd160 selfdestruct sha256 sha3 suicide super tx
gasprice origin mulmod ecrecover balance code codehash call callcode delegatecall
staticcall send transfer stipend gas push pop length concat selector interfaceId
creationCode runtimeCode name min max encode encodePacked decode encodeCall
encodeWithSelector encodeWithSignature wrap unwrap blobhash log0 log1 log2 log3 log4
stop add sub mul div sdiv mod smod exp not lt gt slt sgt eq iszero and or xor
shl shr sar signextend keccak256 pc mload mstore mstore8 sload sstore msize
caller callvalue calldataload calldatasize calldatacopy codesize codecopy extcodesize
extcodecopy returndatasize returndatacopy extcodehash create create2 invalid
origin gasprice blockhash coinbase timestamp number difficulty gaslimit chainid
selfbalance basefee tload tstore mcopy memoryguard datasize dataoffset datacopy
offset slot jump jumpi jumpdest
""".split())
BUILTIN_TYPE = re.compile(r"(?:(?:u?int|bytes)\d*|u?fixed(?:\d+x\d+)?)$")
HINT = re.compile(r"(?:re_ent|tod|intou|vundflw|undrflow|ovrflow|tmstmp|txorigin|unchk(?:_send)?|func_uncheck)\d+$", re.I)
TYPE = re.compile(r"^\s*(?:abstract\s+)?(?:contract|library|interface)\s+")
MEMBER = re.compile(r"^\s*(?:function|constructor|modifier|fallback|receive)\b")
SYSTEM = ("Review only the target Solidity excerpt. Return the benchmark findings as JSON "
          "triples [category, first_line, last_line] using inclusive source line numbers. "
          "Use [] when no annotated finding is present. Context lines are for reference only.")


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def clean(text):
    names = {}
    def replace(m):
        word = m[0]
        if word.startswith(("//", "/*")):
            return " " + "\n" * word.count("\n")
        if WORD.fullmatch(word) and word not in PRESERVED and not BUILTIN_TYPE.fullmatch(word):
            if word not in names:
                names[word] = f"id{len(names)}"
            return names[word]
        return word
    return [line.rstrip() for line in LEX.sub(replace, text).split("\n")]


def read_log(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return [(int(r["loc"]), int(r["length"])) for r in csv.DictReader(stream)]


def source(row, smart):
    """Return cleaned lines, physical input path, original line map and labelled ranges."""
    kind = row["source"]
    if kind == "solidifi_original":
        idx = row["contract_id"].split(":")[1]
        path = sorted((RAW / "SolidiFI-benchmark/buggy_contracts").glob(f"*/buggy_{idx}.sol"))[0]
        lines = path.read_text(encoding="utf8").splitlines()
        numbering = list(range(1, len(lines) + 1))
        for a, length in sorted(read_log(path.with_name(f"BugLog_{idx}.csv")), reverse=True):
            del numbering[a-1:a-1+length]
        text = "\n".join(lines[i-1] for i in numbering)
        findings = []
    else:
        path = RAW / row["path"].replace("\\", "/")
        lines = path.read_text(encoding="utf8").splitlines()
        text = "\n".join(lines)
        numbering = list(range(1, len(lines)+1))
        if kind == "solidifi":
            marks = read_log(path.with_name(path.stem.replace("buggy_", "BugLog_") + ".csv"))
            if ";".join(f"{a}+{n}" for a,n in marks) != row["bug_locs"]:
                raise ValueError(f"A2 and BugLog disagree for {path}")
            findings = [(row["category"], a, a+n-1) for a,n in marks]
        else:
            entry = smart[path.relative_to(RAW / "smartbugs-curated").as_posix()]
            findings = []
            for mark in entry["vulnerabilities"]:
                locs = sorted(set(mark["lines"]))
                if locs != list(range(locs[0], locs[-1]+1)):
                    raise ValueError(f"Non-contiguous upstream annotation in {path}")
                findings.append((mark["category"], locs[0], locs[-1]))
    cleaned = clean(text)
    if len(numbering) != len(cleaned) or any(not 1 <= a <= b <= len(cleaned) for _,a,b in findings):
        raise ValueError(f"Invalid source mapping for {path}")
    unique = sorted(set(findings))
    blank = [f for f in unique if not any(cleaned[f[1]-1:f[2]])]
    return (cleaned, path.relative_to(RAW).as_posix(), numbering,
            [f for f in unique if f not in blank], blank, len(findings)-len(unique))


def runs(numbers):
    result = []
    for n in numbers:
        if result and result[-1][1] + 1 == n:
            result[-1][1] = n
        else:
            result.append([n, n])
    return result


def messages(text, start, context, findings):
    prefix = f"Context:\n{context}\n\n" if context else ""
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": f"{prefix}Target from line {start}:\n{text}"},
            {"role": "assistant", "content": json.dumps(findings, separators=(",", ":"))}]


def budget(tok, chat):
    prompt = len(tok.apply_chat_template(chat[:2], tokenize=True, add_generation_prompt=True,
                                         return_dict=False))
    total = len(tok.apply_chat_template(chat, tokenize=True, return_dict=False))
    return prompt, total - prompt, total


def plan(lines, count):
    """0-based half-open contiguous target spans. Boundaries depend only on source."""
    syntax = [re.sub(STRING, '""', x) for x in lines]
    declarations = [i for i,line in enumerate(syntax) if TYPE.match(line)]
    boundaries = sorted({0, *declarations, len(lines)})
    for a,b in zip(boundaries, boundaries[1:]):
        header_end = a
        if TYPE.match(syntax[a]):
            while header_end < b and "{" not in syntax[header_end]:
                header_end += 1
            header_end = min(header_end+1, b)
        starts = [i for i in range(header_end,b) if MEMBER.match(syntax[i])]
        first_member = starts[0] if starts else b
        def context(s,e):
            if s == a or header_end == a:
                return []
            chosen = list(range(a, min(header_end,s)))
            if count("\n".join(lines[i] for i in chosen)) > 128:
                return []
            terms = set(re.findall(IDENT, "\n".join(lines[s:e])))
            for i in range(header_end, min(s, first_member)):
                # Single-line state declarations referenced by the target.
                decl = re.fullmatch(r"\s*(?!using\b|event\b)([^{};]+?)\s+([\w$]+)\s*(?:=[^;]*)?;\s*", syntax[i])
                if decl and decl[2] in terms:
                    if count("\n".join(lines[j] for j in [*chosen,i])) <= 192:
                        chosen.append(i)
            return chosen
        def size(s,e):
            indices = context(s,e)
            return count("\n".join([*(lines[i] for i in indices), *lines[s:e]]))
        cuts = sorted({a,*starts,b})
        pending = None
        for s,e in zip(cuts,cuts[1:]):
            if pending is not None:
                if size(pending,e) <= NORMAL:
                    continue
                yield pending,s,context(pending,s)
                pending = None
            if size(s,e) <= NORMAL:
                pending = s
            elif size(s,e) <= LONG:
                yield s,e,context(s,e)
            else:
                while s < e:
                    lo,hi = s,e+1
                    while hi-lo > 1:
                        mid = (lo+hi)//2
                        if size(s,mid) <= LONG:
                            lo = mid
                        else:
                            hi = mid
                    if lo == s:
                        raise ValueError(f"Single line {s+1} exceeds {LONG} tokens")
                    yield s,lo,context(s,lo)
                    if lo == e:
                        break
                    overlap = min(40,(lo-s)//5)
                    s = lo-overlap
        if pending is not None:
            yield pending,b,context(pending,b)


def load_inputs():
    with (INTERIM / "contracts.csv").open(encoding="utf8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    smart = json.loads((RAW / "smartbugs-curated/vulnerabilities.json").read_text(encoding="utf8"))
    return rows, {x["path"]: x for x in smart}


def window_label(kind, full, partial, quarantined):
    if quarantined:
        return "quarantined_source"
    if partial:
        return "partial_annotation"
    if full:
        return "positive"
    return "unverified_reconstruction" if kind == "solidifi_original" else "no_recorded_finding"


def target_spans(lines, count):
    """Include up to 20 preceding lines at a cut, within the same type."""
    previous_end = 0
    region = 0
    for s,e,ctx in plan(lines,count):
        if TYPE.match(lines[s]):
            region = s
        if s == previous_end and s > region:
            left = max(region,s-20)
            # A context declaration can move into the body when it is extended.
            keep = [i for i in ctx if i < left]
            combined = "\n".join([*(lines[i] for i in keep),*lines[left:e]])
            if count(combined) <= LONG:
                s,ctx = left,keep
            else:
                # Leave a long member intact and add a short boundary excerpt.
                edge = min(s+20,e)
                if count("\n".join(lines[left:edge])) <= LONG:
                    yield left,edge,[]
        yield s,e,ctx
        previous_end = e


def views(lines, count):
    """Keep primary views and add source-only views straddling adjacent cuts."""
    primary = list(target_spans(lines, count))
    seen = {(s, e) for s, e, _ in primary}
    for s, e, ctx in primary:
        yield s, e, ctx, "primary"
    for (a, b, ctx), (c, d, _) in zip(primary, primary[1:]):
        if TYPE.match(lines[c]) or c > b or d <= b:
            continue
        # Prefer both entire windows. If too long, use their inner halves.
        for s, e, reference in [(a, d, ctx), ((a+c)//2, (b+d+1)//2, ctx)]:
            if (s, e) in seen:
                break
            if count("\n".join([*(lines[i] for i in reference), *lines[s:e]])) <= LONG:
                seen.add((s, e))
                yield s, e, reference, "shifted"
                break


TEMPLATE_TOKENS = re.compile(rf"{STRING}|{NUMBER}|{IDENT}|>>=|<<=|\*\*|\+\+|--|&&|\|\||=>|:=|<<|>>|[+*/%&|^!<>=-]=|\S")


@lru_cache(maxsize=8192)
def template_hash(block):
    # Canonical names local to the span make this comparable across contracts.
    names = {}
    tokens = []
    for match in TEMPLATE_TOKENS.finditer(block):
        word = match[0]
        if ALIAS.fullmatch(word):
            word = names.setdefault(word, f"id{len(names)}")
        tokens.append(word)
    return digest(json.dumps(tokens, ensure_ascii=False, separators=(",", ":")))


def template_ids(lines, full, kind):
    if kind != "solidifi":
        return []
    return [template_hash("\n".join(lines[a-1:b])) for _,a,b in full]


def metadata_only(body):
    meaningful = [line.strip() for line in body.splitlines() if line.strip()]
    return all(re.fullmatch(r"(?:pragma|import)\b[^;]*;", line) for line in meaningful)


def build(output, tok, count, rows, smart):
    with output.open("w", encoding="utf8", newline="\n") as stream:
        for row in rows:
            lines, path, numbering, annotations, blank, _ = source(row, smart)
            for s,e,ctx,view in views(lines, count):
                body = "\n".join(lines[s:e])
                if not body.strip():
                    continue
                full = [f for f in annotations if s < f[1] and f[2] <= e]
                partial = [f for f in annotations if f[1] <= e and f[2] > s and f not in full]
                context = "\n".join(lines[i] for i in ctx)
                chat = messages(body,s+1,context,full)
                prompt, ans, total = budget(tok,chat)
                visible = [*(lines[i] for i in ctx), *lines[s:e]]
                status = window_label(row["source"],full,partial,blank)
                eligible = status in {"positive","no_recorded_finding"} and not metadata_only(body)
                record = dict(contract_id=row["contract_id"], split_unit=row["split_unit"],
                              source=row["source"], source_path=path, start_line=s+1, end_line=e,
                              raw_line_ranges=runs(numbering[s:e]), context_lines=[i+1 for i in ctx],
                              raw_context_lines=[numbering[i] for i in ctx], text=body, context=context,
                              code_tokens=count("\n".join(visible)), prompt_tokens=prompt,
                              answer_tokens=ans, sequence_tokens=total, text_sha=digest("\n".join(visible)),
                              findings=full, partial_findings=partial, view=view,
                              finding_template_ids=template_ids(lines,full,row["source"]),
                              label_status=status, training_candidate=eligible, messages=chat if eligible else None)
                stream.write(json.dumps(record, ensure_ascii=False,separators=(",",":"))+"\n")


def verify(output, tok, count, rows, smart):
    entries = defaultdict(list)
    with output.open(encoding="utf8") as stream:
        for line in stream:
            rec = json.loads(line)
            entries[rec["contract_id"]].append(rec)
    if set(entries) != {r["contract_id"] for r in rows}:
        raise ValueError("Window file and A2 manifest have different contract IDs")
    labels, source_counts, tiers, targets = Counter(), Counter(), Counter(), Counter()
    training_labels, usable_marks = Counter(), Counter()
    input_marks, duplicate_marks, view_counts = Counter(), Counter(), Counter()
    by_category = defaultdict(Counter)
    quarantined = {}
    alias_check = defaultdict(Counter)
    candidate_hashes, template_groups = defaultdict(set), defaultdict(set)
    negative_hashes = set()
    template_positions = defaultdict(set)
    token_counts, lengths, answers = [], [], []
    hashes = defaultdict(set)
    for row in rows:
        cid, kind = row["contract_id"], row["source"]
        lines, path, numbering, annotations, blank, duplicates = source(row,smart)
        input_marks[kind] += len(annotations) + len(blank) + duplicates
        duplicate_marks[kind] += duplicates
        if blank:
            quarantined[cid] = [list(f) for f in blank]
        primary_usable = set()
        found, usable, seen, covered = set(), set(), set(), set()
        for rec in entries[cid]:
            a,b = rec["start_line"],rec["end_line"]
            ctx = rec["context_lines"]
            body = "\n".join(lines[a-1:b])
            context = "\n".join(lines[i-1] for i in ctx)
            rendered = "\n".join([*(lines[i-1] for i in ctx), *lines[a-1:b]])
            full = [f for f in annotations if a <= f[1] <= f[2] <= b]
            partial = [f for f in annotations if f[1] <= b and a <= f[2] and f not in full]
            chat = messages(body,a,context,full)
            p,y,t = budget(tok,chat)
            n = count(rendered)
            status = window_label(kind,full,partial,blank)
            eligible = status in {"positive","no_recorded_finding"} and not metadata_only(body)
            checks = [
                1 <= a <= b <= len(lines), (a,b) not in seen, body.strip(), body == rec["text"],
                ctx == sorted(set(ctx)), all(1 <= i < a for i in ctx), context == rec["context"],
                rec["raw_context_lines"] == [numbering[i-1] for i in ctx],
                rec["raw_line_ranges"] == runs(numbering[a-1:b]), rec["source_path"] == path,
                rec["source"] == kind, rec["split_unit"] == row["split_unit"],
                rec["text_sha"] == digest(rendered), list(map(tuple,rec["findings"])) == full,
                list(map(tuple,rec["partial_findings"])) == partial, rec["label_status"] == status,
                rec["training_candidate"] == eligible, rec["messages"] == (chat if eligible else None),
                n == rec["code_tokens"] <= LONG,
                (p,y,t) == (rec["prompt_tokens"],rec["answer_tokens"],rec["sequence_tokens"]),
                0 < y <= ANSWER, p+ANSWER+AUG <= LIMIT, t <= LIMIT,
                not re.search(r"@vulnerable_at_lines|<yes>\s*<report>|//\s*bug\b|/\*\s*bug\s*\*/", rendered,re.I),
                not any(HINT.search(w) for w in re.findall(IDENT,re.sub(STRING,"",rendered))),
                not LEGACY_ALIAS.search(rendered),
                rec["finding_template_ids"] == template_ids(lines,full,kind),
                rec["view"] in {"primary","shifted"},
            ]
            if not all(checks):
                raise ValueError(f"{cid} lines {a}-{b}: failed checks {[i for i,v in enumerate(checks) if not v]}, answer={y}")
            found.update(full)
            if eligible:
                training_labels[status] += 1
                usable.update(full)
                if rec["view"] == "primary":
                    primary_usable.update(full)
                candidate_hashes[rec["text_sha"]].add(row["split_unit"])
                if not full:
                    negative_hashes.add(rec["text_sha"])
                if kind == "solidifi":
                    alias_check[status]["total"] += 1
                    alias_check[status]["with_canonical_identifier"] += int(bool(ALIAS.search(body)))
                    for mark, tid in zip(full,rec["finding_template_ids"]):
                        template_groups[tid].add(row["split_unit"])
                        template_positions[tid].add((cid, *mark))
            view_counts[rec["view"]] += 1
            seen.add((a,b))
            covered.update(range(a,b+1))
            hashes[rec["text_sha"]].add(row["split_unit"])
            labels[status] += 1
            source_counts[kind] += 1
            tiers["regular" if n <= NORMAL else "long"] += 1
            token_counts.append(n)
            lengths.append(t)
            answers.append(y)
        if set(annotations) != found:
            raise ValueError(f"{cid}: uncovered full annotations {set(annotations)-found}")
        if any(i not in covered and line.strip() for i,line in enumerate(lines,1)):
            raise ValueError(f"{cid}: source lines missing")
        targets[kind] += len(annotations)
        usable_marks[kind] += len(usable)
        for f in annotations:
            values = by_category[f[0]]
            values["valid_unique"] += 1
            values["primary_candidate"] += int(f in primary_usable)
            values["any_candidate"] += int(f in usable)
    # A generated identifier must never separate the two classes by its presence.
    if any(not v["with_canonical_identifier"] for v in alias_check.values()) or len(alias_check) != 2:
        raise ValueError("Canonical identifiers absent in an entire SolidiFI class")
    return dict(version="7b-v2", contracts=len(rows),split_units=len({r["split_unit"] for r in rows}),
                windows=sum(labels.values()),by_source=source_counts,by_label=labels,tiers=tiers,
                fully_covered_source_annotations=targets,training_candidates_by_label=training_labels,
                source_annotations_in_training_candidates=usable_marks,all_nonblank_source_lines_covered=True,
                raw_annotation_rows=input_marks,removed_duplicate_rows=duplicate_marks,
                quarantined_sources_with_blank_annotations=quarantined,views=view_counts,
                coverage_by_category=by_category,solidifi_identifier_check=alias_check,
                candidate_distinct_negative_texts=len(negative_hashes),
                candidate_exact_text_hashes_shared_across_groups=sum(len(v)>1 for v in candidate_hashes.values()),
                candidate_distinct_injection_templates=len(template_groups),
                candidate_templates_in_multiple_groups=sum(len(v)>1 for v in template_groups.values()),
                unique_candidate_marks_with_cross_group_template=sum(
                    len(template_positions[k]) for k,groups in template_groups.items() if len(groups)>1),
                regular_code_limit=NORMAL,long_code_limit=LONG,answer_reserve=ANSWER,
                optional_context_reserve=AUG,sequence_limit=LIMIT,peak_code_tokens=max(token_counts),
                peak_sequence_tokens=max(lengths),peak_answer_tokens=max(answers),
                exact_text_hashes_shared_across_groups=sum(len(v)>1 for v in hashes.values()),
                tokenizer_sha256=FILES,windows_sha256=hashlib.sha256(output.read_bytes()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tokenizer",
        type=Path,
        default=DEFAULT_TOKENIZER,
        help="Local Qwen2.5-Coder tokenizer snapshot directory (or set TRACE_TOKENIZER)",
    )
    parser.add_argument("--verify-only",action="store_true")
    args = parser.parse_args()
    if args.tokenizer is None:
        parser.error("Pass --tokenizer <local_qwen_snapshot_dir> or set TRACE_TOKENIZER")
    for name, expected in FILES.items():
        if hashlib.sha256((args.tokenizer/name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"Tokenizer file differs from the 7B snapshot: {name}")
    tok = AutoTokenizer.from_pretrained(args.tokenizer,local_files_only=True)
    @lru_cache(maxsize=4096)
    def count(text):
        return len(tok.encode(text,add_special_tokens=False,verbose=False))
    rows,smart = load_inputs()
    if args.verify_only:
        report = verify(OUTPUT,tok,count,rows,smart)
        if report != json.loads(REPORT.read_text(encoding="utf8")):
            raise ValueError("Published summary differs from verification")
    else:
        with TemporaryDirectory(dir=INTERIM) as staging:
            output = Path(staging)/OUTPUT.name
            build(output,tok,count,rows,smart)
            report = verify(output,tok,count,rows,smart)
            summary = Path(staging)/REPORT.name
            summary.write_text(json.dumps(report,indent=2)+"\n",encoding="utf8")
            output.replace(OUTPUT)
            summary.replace(REPORT)
    print(json.dumps(report,indent=2))


if __name__ == "__main__":
    main()
