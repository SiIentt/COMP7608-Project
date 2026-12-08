"""Single-load GPU runner for Pure 7B CoT independent detection (two-stage & single-stage).

Run locally or on remote GPU:
    python3 discover_cot_runner.py <in.jsonl> <out.jsonl> --mode single_stage --batch 4
"""
import argparse
import json
import os
import re
import time
from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, GenerationConfig

LEGACY_MODEL = Path("/root/models/models/Qwen--Qwen2.5-Coder-7B-Instruct/snapshots/master")
DEFAULT_MODEL = "Qwen/Qwen2.5-Coder-7B-Instruct"


def resolve_model(cli_model=None):
    val = (cli_model or os.environ.get("TRACE_BASE_MODEL", "")).strip()
    if val:
        return val
    return str(LEGACY_MODEL) if LEGACY_MODEL.exists() else DEFAULT_MODEL

VALID_CATS = {
    "access_control", "arithmetic", "bad_randomness", "denial_of_service",
    "front_running", "other", "reentrancy", "short_addresses",
    "time_manipulation", "unchecked_low_level_calls",
}


def norm(s):
    return re.sub(r"\s+", " ", (s or "").strip())


def extract_findings_block(resp):
    txt = (resp or "").strip()
    m = re.search(r"(?:\[Findings\]|\*\*Findings\*\*|Findings:)\s*\n(.*)", txt, re.S | re.I)
    if m:
        body = m.group(1).strip()
        body = re.sub(r"^```[a-zA-Z]*\s*\n?", "", body)
        body = re.sub(r"\n?```\s*$", "", body)
        return body.strip()
    lines = []
    for ln in txt.splitlines():
        s = ln.strip()
        if s == "NONE" or ("|" in s and s.split("|", 1)[0].strip().lower() in VALID_CATS):
            lines.append(s)
    return "\n".join(lines)


def extract_audit_reasoning(resp):
    txt = (resp or "").strip()
    m = re.search(r"\[Mechanism Audit\]\s*\n(.*?)(?=\n\s*(?:\[Findings\]|\*\*Findings\*\*|Findings:)|$)", txt, re.S | re.I)
    if m:
        return m.group(1).strip()
    return txt.split("[Findings]", 1)[0].strip()[:1200]


def parse_findings(text):
    findings = []
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s or s.upper() == "NONE" or s in ("[]", "```"):
            continue
        parts = [p.strip() for p in s.split("|", 2)]
        if len(parts) < 3:
            continue
        cat = parts[0].lower()
        if cat not in VALID_CATS:
            continue
        digits = re.sub(r"[^0-9]", "", parts[1])
        if not digits:
            continue
        ln_no = int(digits)
        quote = norm(parts[2].strip().strip("`"))
        if quote:
            findings.append({"category": cat, "line": ln_no, "quote": quote})
    return findings


def is_grounded(finding, window_lines, start, end, tol=0):
    ln = finding["line"]
    if not (start - tol <= ln <= end + tol):
        return False
    q = finding["quote"]
    for cand_ln in range(max(start, ln - tol), min(end, ln + tol) + 1):
        src = window_lines.get(str(cand_ln))
        if src is None:
            src = window_lines.get(cand_ln, "")
        if q and q in norm(src):
            return True
    return False


def parse_critic_decision(resp):
    txt = (resp or "").strip()
    verif = ""
    vm = re.search(r"\[Verification\]\s*\n(.*?)(?=\n\s*\[Decision\]|$)", txt, re.S | re.I)
    if vm:
        verif = vm.group(1).strip()
    dm = re.search(r"\[Decision\]\s*\n(.*)", txt, re.S | re.I)
    dec_block = dm.group(1).strip() if dm else (txt.splitlines()[-1].strip() if txt else "")

    for ln in dec_block.splitlines():
        s = ln.strip()
        if not s:
            continue
        up = s.upper()
        if up.startswith("CONFIRM"):
            parts = [p.strip() for p in s.split("|", 2)]
            cat = parts[1].lower() if len(parts) >= 2 and parts[1].lower() in VALID_CATS else None
            summary = parts[2] if len(parts) >= 3 else (parts[1] if len(parts) == 2 else "Confirmed by Critic.")
            return {"decision": "CONFIRM", "category": cat, "summary": summary, "reasoning": verif or txt[:600]}
        if up.startswith("REJECT"):
            parts = [p.strip() for p in s.split("|", 1)]
            summary = parts[1] if len(parts) >= 2 else "Rejected by Critic."
            return {"decision": "REJECT", "category": None, "summary": summary, "reasoning": verif or txt[:600]}

    return {
        "decision": "REJECT",
        "category": None,
        "summary": "Ambiguous Critic output; rejected conservatively.",
        "reasoning": verif or txt[:600],
    }


def generate_batch(model, tok, message_lists, max_new, batch_size, max_input, tag):
    if not message_lists:
        return [], {"tag": tag, "prompts": 0, "seconds": 0.0, "mean_input_tokens": 0.0, "mean_output_tokens": 0.0, "length_truncations": 0}
    prompts = [tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True) for msgs in message_lists]
    lengths = [len(tok(p, add_special_tokens=False)["input_ids"]) for p in prompts]
    order = sorted(range(len(prompts)), key=lambda i: lengths[i])

    generation = GenerationConfig(
        do_sample=False,
        num_beams=1,
        max_new_tokens=max_new,
        eos_token_id=model.generation_config.eos_token_id,
        pad_token_id=tok.pad_token_id,
        use_cache=True,
    )
    stop = generation.eos_token_id
    stop = {stop} if isinstance(stop, int) else set(stop)

    t_start = time.perf_counter()
    results_by_idx = {}
    done = 0
    for i in range(0, len(order), batch_size):
        idxs = order[i:i + batch_size]
        chunk_prompts = [prompts[idx] for idx in idxs]
        enc = tok(chunk_prompts, return_tensors="pt", padding=True, truncation=True, max_length=max_input).to("cuda")
        torch.cuda.synchronize()
        t0 = time.perf_counter()
        with torch.inference_mode():
            out_ids = model.generate(**enc, generation_config=generation)
        torch.cuda.synchronize()
        elapsed = time.perf_counter() - t0
        gen = out_ids[:, enc["input_ids"].shape[1]:].tolist()
        for idx, g_ids, attn in zip(idxs, gen, enc["attention_mask"]):
            end = next((j + 1 for j, t in enumerate(g_ids) if t in stop), len(g_ids))
            trimmed = g_ids[:end]
            results_by_idx[idx] = {
                "response": tok.decode(trimmed, skip_special_tokens=True),
                "input_tokens": int(attn.sum().item()),
                "output_tokens": len(trimmed),
                "elapsed_seconds": round(elapsed / len(idxs), 3),
                "finish_reason": "eos" if (trimmed and trimmed[-1] in stop) else "length",
            }
        done += len(idxs)
        print(f"[{tag}] {done}/{len(prompts)} batch={elapsed:.1f}s", flush=True)

    ordered = [results_by_idx[i] for i in range(len(prompts))]
    total_s = round(time.perf_counter() - t_start, 2)
    stats = {
        "tag": tag,
        "prompts": len(ordered),
        "seconds": total_s,
        "mean_input_tokens": round(sum(r["input_tokens"] for r in ordered) / len(ordered), 1),
        "mean_output_tokens": round(sum(r["output_tokens"] for r in ordered) / len(ordered), 1),
        "length_truncations": sum(1 for r in ordered if r["finish_reason"] == "length"),
    }
    return ordered, stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--mode", choices=["two_stage", "single_stage"], default="two_stage")
    ap.add_argument("--model", default=None, help="Base model HuggingFace ID or local path")
    ap.add_argument("--batch", type=int, default=4)
    ap.add_argument("--max-new-s1", type=int, default=640)
    ap.add_argument("--max-new-s2", type=int, default=320)
    ap.add_argument("--max-input", type=int, default=3800)
    ap.add_argument("--timing-out", type=Path, default=None)
    args = ap.parse_args()

    torch.manual_seed(7608)
    items = [json.loads(ln) for ln in args.input.read_text(encoding="utf-8").splitlines() if ln.strip()]

    model_id = resolve_model(args.model)
    local_only = Path(model_id).exists()
    tok = AutoTokenizer.from_pretrained(model_id, local_files_only=local_only, padding_side="left")
    if tok.pad_token_id is None:
        tok.pad_token_id = tok.eos_token_id
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
        bnb_4bit_use_double_quant=True,
    )
    model = AutoModelForCausalLM.from_pretrained(
        model_id,
        device_map="cuda",
        local_files_only=local_only,
        quantization_config=bnb,
        dtype=torch.bfloat16,
        attn_implementation="sdpa",
    )
    model.eval()

    # ---- Stage 1: flatten prompts across all items ----
    s1_jobs = []
    for item_idx, item in enumerate(items):
        prompts = item.get("stage1_prompts") or []
        if args.mode == "single_stage" and len(prompts) > 1:
            prompts = prompts[:1]
        for p in prompts:
            s1_jobs.append((item_idx, p.get("lens", "cot"), p["messages"]))

    s1_raw, s1_stats = generate_batch(
        model, tok, [j[2] for j in s1_jobs],
        max_new=args.max_new_s1, batch_size=args.batch, max_input=args.max_input,
        tag=f"{args.mode}_stage1",
    )

    per_item_s1_out = [[] for _ in items]
    per_item_grounded = [[] for _ in items]
    seen_keys = [set() for _ in items]

    for (item_idx, lens, _), res in zip(s1_jobs, s1_raw):
        item = items[item_idx]
        resp = res["response"]
        per_item_s1_out[item_idx].append({
            "lens": lens,
            "response": resp,
            "input_tokens": res["input_tokens"],
            "output_tokens": res["output_tokens"],
            "finish_reason": res["finish_reason"],
        })
        audit_text = extract_audit_reasoning(resp)
        fblock = extract_findings_block(resp)
        parsed = parse_findings(fblock)
        wlines = item.get("window_lines") or {}
        st, en = int(item["start_line"]), int(item["end_line"])
        for pf in parsed:
            if not is_grounded(pf, wlines, st, en, tol=0):
                continue
            key = (pf["category"], pf["line"])
            if key in seen_keys[item_idx]:
                continue
            seen_keys[item_idx].add(key)
            per_item_grounded[item_idx].append({
                "category": pf["category"],
                "line": pf["line"],
                "quote": pf["quote"],
                "lens": lens,
                "audit_reasoning": audit_text,
            })

    # ---- Stage 2: Critic verification ----
    per_item_s2 = [[] for _ in items]
    per_item_final = [[] for _ in items]
    per_item_rejected = [[] for _ in items]
    s2_stats = None

    if args.mode == "single_stage":
        for idx in range(len(items)):
            per_item_final[idx] = per_item_grounded[idx]
    else:
        s2_jobs = []
        for item_idx, item in enumerate(items):
            user_ctx = item["user_ctx"]
            critic_sys = item["critic_system"]
            for cand in per_item_grounded[item_idx]:
                cand_msg = (
                    f"{user_ctx}\n\n"
                    "[Proposed Candidate Finding]\n"
                    f"Lens: {cand['lens']}\n"
                    f"Category: {cand['category']}\n"
                    f"Line: {cand['line']}\n"
                    f"Quote: {cand['quote']}\n"
                    f"Stage-1 Mechanism Audit:\n{cand['audit_reasoning']}"
                )
                s2_jobs.append((item_idx, cand, [
                    {"role": "system", "content": critic_sys},
                    {"role": "user", "content": cand_msg},
                ]))

        s2_raw, s2_stats = generate_batch(
            model, tok, [j[2] for j in s2_jobs],
            max_new=args.max_new_s2, batch_size=args.batch, max_input=args.max_input,
            tag="two_stage_critic",
        )

        for (item_idx, cand, _), res in zip(s2_jobs, s2_raw):
            dec = parse_critic_decision(res["response"])
            rec = {
                "category": cand["category"],
                "line": cand["line"],
                "quote": cand["quote"],
                "lens": cand["lens"],
                "decision": dec["decision"],
                "confirmed_category": dec["category"] or cand["category"],
                "critic_summary": dec["summary"],
                "critic_reasoning": dec["reasoning"],
                "raw_critic_response": res["response"],
                "input_tokens": res["input_tokens"],
                "output_tokens": res["output_tokens"],
            }
            per_item_s2[item_idx].append(rec)
            if dec["decision"] == "CONFIRM":
                per_item_final[item_idx].append({
                    "category": dec["category"] or cand["category"],
                    "line": cand["line"],
                    "quote": cand["quote"],
                    "lens": cand["lens"],
                    "audit_reasoning": cand["audit_reasoning"],
                    "critic_reasoning": dec["reasoning"],
                    "critic_summary": dec["summary"],
                })
            else:
                per_item_rejected[item_idx].append({
                    "category": cand["category"],
                    "line": cand["line"],
                    "quote": cand["quote"],
                    "lens": cand["lens"],
                    "critic_summary": dec["summary"],
                    "critic_reasoning": dec["reasoning"],
                })

    args.output.parent.mkdir(parents=True, exist_ok=True)
    out_rows = []
    for idx, item in enumerate(items):
        out_rows.append({
            "window_id": item["window_id"],
            "mode": args.mode,
            "stage1_outputs": per_item_s1_out[idx],
            "stage1_grounded": per_item_grounded[idx],
            "stage2_results": per_item_s2[idx],
            "final_findings": per_item_final[idx],
            "rejected_findings": per_item_rejected[idx],
        })
    args.output.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in out_rows) + "\n", encoding="utf-8")

    timing = {"mode": args.mode, "items": len(items), "stage1": s1_stats, "stage2": s2_stats}
    if args.timing_out:
        args.timing_out.parent.mkdir(parents=True, exist_ok=True)
        args.timing_out.write_text(json.dumps(timing, indent=2) + "\n", encoding="utf-8")
    print("DONE:", json.dumps(timing), flush=True)


if __name__ == "__main__":
    main()
