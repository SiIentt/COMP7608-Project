"""Score RQ3 repair arms locally (solc compile, Slither clear, ABI, EVM tests)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import repair_patch as rp

BENCH_PATH = ROOT / "results/product-v1/repair-bench-30.jsonl"
INIT_PROMPTS = ROOT / ".tmp/repair-prompts-init.jsonl"
INIT_OUTS = ROOT / ".tmp/repair-out-init.jsonl"
RETRY_PROMPTS = ROOT / ".tmp/repair-prompts-retry.jsonl"
RETRY_OUTS = ROOT / ".tmp/repair-out-retry.jsonl"
SC_INIT_PROMPTS = ROOT / ".tmp/repair-prompts-sc-init.jsonl"
SC_INIT_OUTS = ROOT / ".tmp/repair-out-sc-init.jsonl"
SC_RETRY_PROMPTS = ROOT / ".tmp/repair-prompts-sc-retry.jsonl"
SC_RETRY_OUTS = ROOT / ".tmp/repair-out-sc-retry.jsonl"
DETAIL_OUT = ROOT / "results/product-v1/repair-runs-detail.json"
AUDIT_PATH = ROOT / "results/product-v1/repair-audit-30.json"
AUDIT_SC_PATH = ROOT / "results/product-v1/repair-audit-sc-30.json"
SCORES_OUT = ROOT / "results/product-v1/repair-rq3-scores.json"


def _summarize_arm(label, rows, arm_key, audit_map=None):
    n = len(rows)
    arms = [r["arms"][arm_key] for r in rows]
    sig = [a for a in arms if a.get("has_signal") is True]
    clr = [a for a in sig if a.get("alert_cleared") is True]
    fix_rows = [a for r, a in zip(rows, arms) if r["group"] == "fixture"]

    def rate(num, den):
        return round(num / den, 4) if den else None

    genuine_rate = None
    if audit_map is not None and arm_key in ("trace_retry1", "trace_sc_retry1"):
        ok_aud = sum(
            1 for r in rows
            if r["id"] in audit_map and audit_map[r["id"]]["audit_verdict"] in ("genuine_fix", "abi_changed_fix")
        )
        genuine_rate = rate(ok_aud, n)

    return {
        "label": label,
        "arm": arm_key,
        "n": n,
        "compile_num": sum(1 for a in arms if a["compiles"]),
        "compile_rate": rate(sum(1 for a in arms if a["compiles"]), n),
        "non_trivial_rate": rate(sum(1 for a in arms if a["non_trivial"]), n),
        "alert_clear_num": len(clr),
        "alert_clear_den": len(sig),
        "alert_clear_rate": rate(len(clr), len(sig)),
        "abi_same_num": sum(1 for a in arms if a["abi_same"]),
        "abi_same_rate": rate(sum(1 for a in arms if a["abi_same"]), n),
        "fixture_evm_pass_num": sum(1 for a in fix_rows if a.get("evm_passed") is True) if fix_rows else None,
        "fixture_evm_pass_den": len(fix_rows) if fix_rows else None,
        "fixture_evm_pass_rate": rate(sum(1 for a in fix_rows if a.get("evm_passed") is True), len(fix_rows)) if fix_rows else None,
        "genuine_fix_rate": genuine_rate,
        "mean_seconds": round(sum(a.get("seconds", 0.0) for a in arms) / n, 2) if n else 0.0,
        "mean_prompt_tokens": round(sum(a.get("prompt_tokens", 0) for a in arms) / n, 1) if n else 0.0,
        "mean_completion_tokens": round(sum(a.get("completion_tokens", 0) for a in arms) / n, 1) if n else 0.0,
    }


def aggregate_scores():
    detail = json.loads(DETAIL_OUT.read_text(encoding="utf-8"))
    items = detail["items"]
    audit = json.loads(AUDIT_PATH.read_text(encoding="utf-8"))
    audit_map = {r["id"]: r for r in audit["items"]}
    audit_sc_map = None
    if AUDIT_SC_PATH.exists():
        audit_sc = json.loads(AUDIT_SC_PATH.read_text(encoding="utf-8"))
        audit_sc_map = {r["id"]: r for r in audit_sc["items"]}

    fix_rows = [r for r in items if r["group"] == "fixture"]
    real_rows = [r for r in items if r["group"] == "real"]
    has_sc = bool(items and "trace_selfcontained" in items[0]["arms"])

    arms = [
        _summarize_arm("Base Qwen2.5-Coder-7B (no Trace)", items, "base_raw"),
        _summarize_arm("Trace-guided (1st pass, raw advice)", items, "trace_guided"),
        _summarize_arm("Trace-guided + solc retry1 (raw advice)", items, "trace_retry1", audit_map=audit_map),
        _summarize_arm("Trace-guided + retry1 · fixtures", fix_rows, "trace_retry1", audit_map=audit_map),
        _summarize_arm("Trace-guided + retry1 · real contracts", real_rows, "trace_retry1", audit_map=audit_map),
    ]
    if has_sc:
        arms.extend([
            _summarize_arm("Trace-selfcontained (1st pass, no-import rule)", items, "trace_selfcontained"),
            _summarize_arm("Trace-selfcontained + solc retry1", items, "trace_sc_retry1", audit_map=audit_sc_map),
            _summarize_arm("Trace-selfcontained + retry1 · fixtures", fix_rows, "trace_sc_retry1", audit_map=audit_sc_map),
            _summarize_arm("Trace-selfcontained + retry1 · real contracts", real_rows, "trace_sc_retry1", audit_map=audit_sc_map),
        ])

    cats = ["reentrancy", "access_control", "unchecked_low_level_calls", "arithmetic", "time_manipulation", "bad_randomness"]
    by_cat = []
    for cat in cats:
        crows = [r for r in items if r["category"] == cat]
        br = _summarize_arm(cat, crows, "base_raw")
        tr1 = _summarize_arm(cat, crows, "trace_retry1", audit_map=audit_map)
        cat_row = {
            "category": cat,
            "n": len(crows),
            "base_compile": f"{br['compile_num']}/{br['n']}",
            "base_evm": f"{br['fixture_evm_pass_num']}/{br['fixture_evm_pass_den']}" if br["fixture_evm_pass_den"] else None,
            "tr1_compile": f"{tr1['compile_num']}/{tr1['n']}",
            "tr1_alert_clear": f"{tr1['alert_clear_num']}/{tr1['alert_clear_den']}" if tr1["alert_clear_den"] else "0/0",
            "tr1_abi_same": f"{tr1['abi_same_num']}/{tr1['n']}",
            "tr1_evm": f"{tr1['fixture_evm_pass_num']}/{tr1['fixture_evm_pass_den']}" if tr1["fixture_evm_pass_den"] else None,
            "tr1_genuine_fix": sum(1 for r in crows if audit_map[r["id"]]["audit_verdict"] in ("genuine_fix", "abi_changed_fix")),
            "tr1_partial": sum(1 for r in crows if audit_map[r["id"]]["audit_verdict"] == "partial_or_superficial"),
            "tr1_failed": sum(1 for r in crows if audit_map[r["id"]]["audit_verdict"] == "failed"),
        }
        if has_sc:
            sc1 = _summarize_arm(cat, crows, "trace_sc_retry1", audit_map=audit_sc_map)
            cat_row.update({
                "sc1_compile": f"{sc1['compile_num']}/{sc1['n']}",
                "sc1_alert_clear": f"{sc1['alert_clear_num']}/{sc1['alert_clear_den']}" if sc1["alert_clear_den"] else "0/0",
                "sc1_abi_same": f"{sc1['abi_same_num']}/{sc1['n']}",
                "sc1_evm": f"{sc1['fixture_evm_pass_num']}/{sc1['fixture_evm_pass_den']}" if sc1["fixture_evm_pass_den"] else None,
            })
            if audit_sc_map is not None:
                cat_row.update({
                    "sc1_genuine_fix": sum(1 for r in crows if audit_sc_map[r["id"]]["audit_verdict"] in ("genuine_fix", "abi_changed_fix")),
                    "sc1_partial": sum(1 for r in crows if audit_sc_map[r["id"]]["audit_verdict"] == "partial_or_superficial"),
                    "sc1_failed": sum(1 for r in crows if audit_sc_map[r["id"]]["audit_verdict"] == "failed"),
                })
        by_cat.append(cat_row)

    def _audit_counts(sub, amap):
        keys = ["genuine_fix", "abi_changed_fix", "partial_or_superficial", "failed"]
        return {k: sum(1 for r in sub if amap[r["id"]]["audit_verdict"] == k) for k in keys}

    item_flags = []
    for r in items:
        arms_compact = {}
        for ak, av in (r.get("arms") or {}).items():
            arms_compact[ak] = {
                "compiles": bool(av.get("compiles")),
                "abi_same": bool(av.get("abi_same")),
                "has_signal": av.get("has_signal"),
                "alert_cleared": av.get("alert_cleared"),
                "evm_passed": av.get("evm_passed"),
            }
        item_flags.append({"id": r["id"], "group": r["group"], "arms": arms_compact})

    payload = {
        "n_total": len(items),
        "n_fixtures": len(fix_rows),
        "n_real": len(real_rows),
        "arms": arms,
        "by_category": by_cat,
        "audit_summary": {
            "all_30": _audit_counts(items, audit_map),
            "fixtures_15": _audit_counts(fix_rows, audit_map),
            "real_15": _audit_counts(real_rows, audit_map),
        },
        "live_e2e_check": {
            "file": "reentrancy_insecure.sol",
            "cid": "scan-reentrancy_i-0001",
            "solc_version": "0.5.17",
            "compiles": True,
            "alert_cleared": True,
            "abi_same": True,
            "non_trivial": True,
            "retries": 0,
            "elapsed_seconds": 20.7,
            "note": "Verified after adding self-contained no-import prompt rule to repair_patch.py.",
        },
        "item_flags": item_flags,
    }
    if audit_sc_map is not None:
        payload["audit_sc_summary"] = {
            "all_30": _audit_counts(items, audit_sc_map),
            "fixtures_15": _audit_counts(fix_rows, audit_sc_map),
            "real_15": _audit_counts(real_rows, audit_sc_map),
        }
    SCORES_OUT.write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print("Wrote", SCORES_OUT)
    for row in arms:
        print(" ", row["label"], "-> compile:", row["compile_rate"], "clr:", f"{row['alert_clear_num']}/{row['alert_clear_den']}",
              "abi:", row["abi_same_rate"], "evm:", row["fixture_evm_pass_rate"], "audit:", row["genuine_fix_rate"])


def _load_map(path, key="id"):
    p = Path(path)
    if not p.exists():
        return {}
    return {r[key]: r for r in (json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip())}


def _score_pair_with_retry(it, init_pm, init_out, retry_pm_map, retry_out_map, retry_pid):
    patched = rp.apply_patch(it["source"], init_pm["target"], init_out["response"])
    ver = rp.verify_patch(
        it["source"], patched, it["filename"], it["finding"],
        pair_name=it.get("pair_name"), orig_compiler_ver=it.get("solc_version"),
    )
    first_arm = {
        **ver,
        "mode": init_pm["target"]["mode"],
        "seconds": init_out.get("seconds", 0.0),
        "prompt_tokens": init_out.get("prompt_tokens", 0),
        "completion_tokens": init_out.get("completion_tokens", 0),
        "patched_source": patched,
    }
    if first_arm["compiles"] or retry_pid not in retry_out_map:
        retry_arm = dict(first_arm, retried=False)
    else:
        rpm = retry_pm_map[retry_pid]
        rout = retry_out_map[retry_pid]
        patched_r = rp.apply_patch(it["source"], rpm["target"], rout["response"])
        ver_r = rp.verify_patch(
            it["source"], patched_r, it["filename"], it["finding"],
            pair_name=it.get("pair_name"), orig_compiler_ver=it.get("solc_version"),
        )
        retry_arm = {
            **ver_r,
            "mode": rpm["target"]["mode"],
            "retried": True,
            "seconds": round(first_arm["seconds"] + rout.get("seconds", 0.0), 2),
            "prompt_tokens": first_arm["prompt_tokens"] + rout.get("prompt_tokens", 0),
            "completion_tokens": first_arm["completion_tokens"] + rout.get("completion_tokens", 0),
            "patched_source": patched_r,
        }
    return first_arm, retry_arm


def main(sc_only=False):
    bench = [json.loads(ln) for ln in BENCH_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    existing_map = {}
    if sc_only and DETAIL_OUT.exists():
        old_detail = json.loads(DETAIL_OUT.read_text(encoding="utf-8"))
        existing_map = {r["id"]: r for r in old_detail.get("items", [])}

    if not sc_only:
        init_p = _load_map(INIT_PROMPTS)
        init_o = _load_map(INIT_OUTS)
        retry_p = _load_map(RETRY_PROMPTS)
        retry_o = _load_map(RETRY_OUTS)

    sc_init_p = _load_map(SC_INIT_PROMPTS)
    sc_init_o = _load_map(SC_INIT_OUTS)
    sc_retry_p = _load_map(SC_RETRY_PROMPTS)
    sc_retry_o = _load_map(SC_RETRY_OUTS)
    has_sc = bool(sc_init_o)

    detail = {"items": []}

    for it in bench:
        iid = it["id"]
        if sc_only and iid in existing_map:
            entry = dict(existing_map[iid])
            entry["arms"] = dict(existing_map[iid]["arms"])
        else:
            entry = {
                "id": iid,
                "group": it["group"],
                "pair_name": it.get("pair_name"),
                "cid": it["cid"],
                "filename": it["filename"],
                "contract_id": it["contract_id"],
                "solc_version": it["solc_version"],
                "category": it["finding"]["category"],
                "detector": it["finding"]["detector"],
                "fn_sig": it["finding"].get("fn_sig"),
                "arms": {},
            }
            pm_b, out_b = init_p[f"{iid}__base"], init_o[f"{iid}__base"]
            pat_b = rp.apply_patch(it["source"], pm_b["target"], out_b["response"])
            ver_b = rp.verify_patch(
                it["source"], pat_b, it["filename"], it["finding"],
                pair_name=it.get("pair_name"), orig_compiler_ver=it.get("solc_version"),
            )
            entry["arms"]["base_raw"] = {
                **ver_b,
                "mode": pm_b["target"]["mode"],
                "seconds": out_b.get("seconds", 0.0),
                "prompt_tokens": out_b.get("prompt_tokens", 0),
                "completion_tokens": out_b.get("completion_tokens", 0),
                "patched_source": pat_b,
            }
            tg, tr1 = _score_pair_with_retry(
                it, init_p[f"{iid}__trace"], init_o[f"{iid}__trace"], retry_p, retry_o, f"{iid}__retry1"
            )
            entry["arms"]["trace_guided"] = tg
            entry["arms"]["trace_retry1"] = tr1

        if has_sc:
            sc0, sc1 = _score_pair_with_retry(
                it, sc_init_p[f"{iid}__sc"], sc_init_o[f"{iid}__sc"], sc_retry_p, sc_retry_o, f"{iid}__sc_retry1"
            )
            entry["arms"]["trace_selfcontained"] = sc0
            entry["arms"]["trace_sc_retry1"] = sc1

        detail["items"].append(entry)
        tr1 = entry["arms"]["trace_retry1"]
        sc_msg = ""
        if has_sc:
            sc0 = entry["arms"]["trace_selfcontained"]
            sc1 = entry["arms"]["trace_sc_retry1"]
            sc_msg = (
                f" | sc(c={int(sc0['compiles'])},clr={sc0['alert_cleared']},evm={sc0['evm_passed']})"
                f" | sc1(c={int(sc1['compiles'])},clr={sc1['alert_cleared']},abi={int(sc1['abi_same'])},evm={sc1['evm_passed']},ret={int(sc1['retried'])})"
            )
        print(
            f"{iid:8s} {entry['category']:25s} | "
            f"base(c={int(entry['arms']['base_raw']['compiles'])},evm={entry['arms']['base_raw']['evm_passed']}) | "
            f"tr1(c={int(tr1['compiles'])},clr={tr1['alert_cleared']},evm={tr1['evm_passed']})"
            + sc_msg
        )

    DETAIL_OUT.write_text(json.dumps(detail, indent=1, ensure_ascii=False), encoding="utf-8")
    print("Wrote", DETAIL_OUT)


if __name__ == "__main__":
    if "--aggregate-only" not in sys.argv:
        main(sc_only="--sc-only" in sys.argv)
    if AUDIT_PATH.exists() and DETAIL_OUT.exists():
        aggregate_scores()
