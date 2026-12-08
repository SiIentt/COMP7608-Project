"""Build the 30-item RQ3 repair benchmark (15 fixtures + 15 real confirmed) and stage 60 prompts."""
import csv
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import recall_patterns
import repair_evm_tests
import repair_patch
import triage_advice
import triage_candidates
import triage_flow
import triage_scan as ts

FIXTURES_DIR = ROOT / "results/product-v1/fixtures-repair"
BENCH_OUT = ROOT / "results/product-v1/repair-bench-30.jsonl"
PROMPTS_OUT = ROOT / ".tmp/repair-prompts-init.jsonl"

FIXTURE_META = {
    "a1-bank": ("reentrancy-eth", "reentrancy", "withdraw()", "External call sends Ether before zeroing balances[msg.sender]."),
    "a2-wallet": ("reentrancy-eth", "reentrancy", "pull()", "External call sends Ether to treasury before decrementing credit[msg.sender]."),
    "a3-refund": ("reentrancy-eth", "reentrancy", "refundAll()", "Loop calls c.call{value: amount} before zeroing owed[c]."),
    "b1-txorigin": ("tx-origin", "access_control", "withdrawAll()", "Authorization uses tx.origin == owner instead of msg.sender == owner."),
    "b2-missing-ac": ("missing-access-control", "access_control", "setOwner(address)", "Public setOwner(address) updates owner without checking msg.sender == owner."),
    "b3-initializer": ("unprotected-initializer", "access_control", "initialize(address)", "initialize(address) can be called repeatedly without checking initialized."),
    "c1-lowlevel": ("unchecked-lowlevel", "unchecked_low_level_calls", "forward(address,bytes)", "Return boolean of target.call{value: msg.value}(data) is ignored."),
    "c2-erc20-transfer": ("unchecked-transfer", "unchecked_low_level_calls", "pay(address,uint256)", "Return boolean of token.transfer(to, amount) is ignored."),
    "c3-send": ("unchecked-send", "unchecked_low_level_calls", "tip(address)", "Return boolean of to.send(msg.value) is ignored."),
    "d1-div-before-mul": ("divide-before-multiply", "arithmetic", "sharesFor(uint256)", "Integer division amount / price is multiplied by 1e18 afterwards, truncating precision."),
    "d2-unchecked-sub": ("unchecked-arithmetic", "arithmetic", "spend(uint256)", "unchecked { total -= amount; } underflows silently when amount > total."),
    "d3-fee-truncation": ("divide-before-multiply", "arithmetic", "fee(uint256,uint256)", "Integer division amount / 10000 is multiplied by bps afterwards, truncating small fees to zero."),
    "e1-timestamp-draw": ("weak-randomness", "bad_randomness", "draw()", "On-chain block.timestamp and block.prevrandao are used to derive randomness."),
    "e2-blockhash-dice": ("weak-prng", "bad_randomness", "roll()", "On-chain blockhash(block.number - 1) is used to compute dice outcome."),
    "e3-timestamp-eq": ("timestamp", "time_manipulation", "released()", "Strict equality block.timestamp == unlockAt can be missed if no tx runs in that exact second."),
}


def _scan_single(path, hint_detector=None):
    src = path.read_text(encoding="utf-8", errors="replace")
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        (work / path.name).write_text(src, encoding="utf-8")
        ver, compiler, _ = ts.pick_compiler(path.name, work, ts.pragma_versions(src))
        payload = ts.run_slither(path.name, work, compiler)
    dets = payload.get("results", {}).get("detectors") or []
    matched = None
    for d in dets:
        if hint_detector and d.get("check") == hint_detector:
            matched = d
            break
    if matched is None and dets:
        for d in dets:
            if d.get("check") in ts.SCAN_MAPPING:
                matched = d
                break
    return src, ver, matched


def _build_fixture_items():
    items = []
    for idx, pair_dir in enumerate(sorted(p for p in FIXTURES_DIR.iterdir() if p.is_dir()), start=1):
        pair = pair_dir.name
        vuln_path = pair_dir / "vuln.sol"
        det, cat, fn_sig, fallback_claim = FIXTURE_META[pair]
        src, ver, matched = _scan_single(vuln_path, hint_detector=det)
        lines = src.splitlines()

        target_lines = [1, len(lines)]
        claim = fallback_claim
        anc = triage_candidates.anchor(matched, vuln_path.name) if matched else None
        if anc:
            target_lines = [anc[0], anc[1]]
            claim = (matched.get("description") or fallback_claim).strip()[:500]
        else:
            if matched and matched.get("description"):
                claim = matched["description"].strip()[:500]
            # Find function line for b2/b3/d2/e1
            fn_name = fn_sig.split("(", 1)[0]
            for li, ln in enumerate(lines, start=1):
                if f"function {fn_name}" in ln:
                    target_lines = [li, min(len(lines), li + 4)]
                    break

        flow = triage_flow.evidence(det, target_lines, fn_sig, lines, path=vuln_path)
        advice = triage_advice.advice_for(det, cat, "confirmed", "Model flagged confirmed.", target_lines, flow=flow)
        items.append({
            "id": f"fix-{idx:02d}",
            "group": "fixture",
            "pair_name": pair,
            "cid": f"fix-{pair}",
            "filename": f"{pair}-vuln.sol",
            "contract_id": f"fixture:{pair}",
            "solc_version": ver,
            "source": src,
            "finding": {
                "cid": f"fix-{pair}",
                "detector": det,
                "category": cat,
                "lines": target_lines,
                "fn_sig": fn_sig,
                "tool_claim": claim,
                "flow": flow,
                "advice": advice,
            },
        })
    return items


def _build_real_items(target_per_cat=3):
    cmap = {
        r["contract_id"]: ROOT / "data/raw" / r["path"].replace("\\", "/")
        for r in csv.DictReader((ROOT / "data/interim/contracts.csv").open(encoding="utf-8"))
    }
    cands = {
        json.loads(ln)["cid"]: json.loads(ln)
        for ln in (ROOT / "results/triage-v1/candidates.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    }
    confirmed = {}
    for fn in [
        "results/triage-v1/gold-v2.jsonl",
        "results/triage-v1/labels-v2-part1-labeled.jsonl",
        "results/triage-v1/labels-v2-part2-labeled.jsonl",
        "results/triage-v1/labels-v2-part3-labeled.jsonl",
    ]:
        p = ROOT / fn
        if not p.exists():
            continue
        for ln in p.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            r = json.loads(ln)
            if r.get("verdict") == "confirmed" and r.get("cid") in cands:
                confirmed.setdefault(r["cid"], r)

    pool = []
    for cid, g in confirmed.items():
        c = cands[cid]
        sp = cmap.get(c["contract_id"])
        if not sp or not sp.exists():
            continue
        src = sp.read_text(encoding="utf-8", errors="replace")
        n_lines = len(src.splitlines())
        if n_lines <= 320:
            pool.append((n_lines, cid, c, sp, src))
    pool.sort(key=lambda x: (x[0], x[1]))

    wanted_cats = [
        "reentrancy",
        "access_control",
        "unchecked_low_level_calls",
        "time_manipulation",
        "bad_randomness",
    ]
    by_cat = {cat: [] for cat in wanted_cats}
    seen_fn_key = set()

    for n_lines, cid, c, sp, src in pool:
        cat = c.get("category")
        if cat not in by_cat or len(by_cat[cat]) >= target_per_cat:
            continue
        fn_sig = (c.get("fn_sig") or "").strip()
        fn_key = (c["contract_id"], fn_sig or tuple(c.get("lines") or []))
        if fn_key in seen_fn_key:
            continue
        try:
            _, ver, matched = _scan_single(sp, hint_detector=c.get("detector"))
        except Exception:
            continue
        seen_fn_key.add(fn_key)
        lines = c.get("lines") or [1, 1]
        claim = (c.get("tool_text") or (matched or {}).get("description") or "").strip()[:500]
        flow = triage_flow.evidence(c.get("detector"), lines, fn_sig, src.splitlines(), path=sp)
        advice = triage_advice.advice_for(c.get("detector"), cat, "confirmed", "Confirmed benchmark defect.", lines, flow=flow)
        by_cat[cat].append({
            "group": "real",
            "pair_name": None,
            "cid": cid,
            "filename": sp.name,
            "contract_id": c["contract_id"],
            "solc_version": ver,
            "source": src,
            "finding": {
                "cid": cid,
                "detector": c.get("detector"),
                "category": cat,
                "lines": lines,
                "fn_sig": fn_sig,
                "tool_claim": claim,
                "flow": flow,
                "advice": advice,
            },
        })

    items = []
    for cat in wanted_cats:
        items.extend(by_cat[cat])
    # Top up to 15 if any category had < 3
    if len(items) < 15:
        used_cids = {it["cid"] for it in items}
        for n_lines, cid, c, sp, src in pool:
            if len(items) >= 15:
                break
            if cid in used_cids:
                continue
            fn_sig = (c.get("fn_sig") or "").strip()
            fn_key = (c["contract_id"], fn_sig or tuple(c.get("lines") or []))
            if fn_key in seen_fn_key:
                continue
            try:
                _, ver, matched = _scan_single(sp, hint_detector=c.get("detector"))
            except Exception:
                continue
            seen_fn_key.add(fn_key)
            used_cids.add(cid)
            lines = c.get("lines") or [1, 1]
            cat = c.get("category")
            claim = (c.get("tool_text") or (matched or {}).get("description") or "").strip()[:500]
            flow = triage_flow.evidence(src, c.get("detector"), cat, lines, fn_sig=fn_sig)
            advice = triage_advice.advice_for(c.get("detector"), cat, "confirmed", lines, "Confirmed benchmark defect.", flow=flow)
            items.append({
                "group": "real",
                "pair_name": None,
                "cid": cid,
                "filename": sp.name,
                "contract_id": c["contract_id"],
                "solc_version": ver,
                "source": src,
                "finding": {
                    "cid": cid,
                    "detector": c.get("detector"),
                    "category": cat,
                    "lines": lines,
                    "fn_sig": fn_sig,
                    "tool_claim": claim,
                    "flow": flow,
                    "advice": advice,
                },
            })

    for idx, it in enumerate(items, start=1):
        it["id"] = f"real-{idx:02d}"
    return items


def main():
    fix_items = _build_fixture_items()
    real_items = _build_real_items(target_per_cat=3)
    all_items = fix_items + real_items
    assert len(fix_items) == 15, f"Expected 15 fixtures, got {len(fix_items)}"
    assert len(real_items) == 15, f"Expected 15 real items, got {len(real_items)}"

    BENCH_OUT.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in all_items), encoding="utf-8")

    prompts = []
    for it in all_items:
        msg_base, tgt_base = repair_patch.build_prompt_base(it["source"], it["finding"])
        msg_trace, tgt_trace = repair_patch.build_prompt_trace(it["source"], it["finding"])
        prompts.append({"id": f"{it['id']}__base", "item_id": it["id"], "arm": "base_raw", "target": tgt_base, "messages": msg_base})
        prompts.append({"id": f"{it['id']}__trace", "item_id": it["id"], "arm": "trace_guided", "target": tgt_trace, "messages": msg_trace})

    PROMPTS_OUT.parent.mkdir(parents=True, exist_ok=True)
    PROMPTS_OUT.write_text("".join(json.dumps(p, ensure_ascii=False) + "\n" for p in prompts), encoding="utf-8")

    from collections import Counter
    cat_fix = Counter(it["finding"]["category"] for it in fix_items)
    cat_real = Counter(it["finding"]["category"] for it in real_items)
    modes = Counter(p["target"]["mode"] for p in prompts if p["arm"] == "trace_guided")
    print("bench_total:", len(all_items), "fixtures:", len(fix_items), "real:", len(real_items))
    print("fixture_cats:", dict(cat_fix))
    print("real_cats:", dict(cat_real))
    print("window_modes:", dict(modes))
    print("prompts_staged:", len(prompts), "->", PROMPTS_OUT)


if __name__ == "__main__":
    main()
