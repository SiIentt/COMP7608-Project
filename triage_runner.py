"""Run triage (verdict on one Slither alert) over candidates.jsonl on GPU."""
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

SYSTEM = ("You review static-analysis alerts on Solidity code. Judge one alert at a time "
          "using only the provided excerpt. Never mention code outside the excerpt.")

RULES = (
    "\n\nReply with one JSON object and nothing else:\n"
    '{"verdict":"confirmed|likely|insufficient","category":"<category>",'
    '"evidence_line":<int>,"evidence_quote":"<text>","reason":"<text>"}\n'
    "- confirmed: the excerpt shows the construct the alert depends on, and the local path supports the consequence.\n"
    "- likely: the construct is visible but reachability or external constraints need code outside the excerpt.\n"
    "- insufficient: the construct the alert depends on is absent, or the excerpt shows a different construct.\n"
    "- evidence_line must be inside the excerpt's line range; evidence_quote must be an exact substring of that line, else use \"\".\n"
    "- reason: at most two sentences, at most 60 words.\n"
    "No Markdown, no backticks, no commentary before or after the object."
)


HINT = (
    "\n- insufficient also applies when the alert's construct is visible but the excerpt does not prove harm:"
    " the recipient is a fixed privileged address (owner/admin/fee beneficiary), the amount is constant zero,"
    " or the excerpt ends before any consequence. Choose insufficient over confirmed unless the excerpt itself proves harm."
)


def build(row):
    lines = row["slice"]
    lo, hi = row["slice_lines"]
    body = "\n".join(lines)
    user = (
        "[Alert] detector=%s category=%s impact=%s confidence=%s lines=%s\n"
        "[Tool claim]\n%s\n"
        "[Enclosing function]\n%s\n"
        "[Excerpt lines %d-%d]\n%s"
        % (row["detector"], row["category"], row["impact"], row["confidence"],
           "%d-%d" % tuple(row["lines"]), (row.get("tool_text") or "").strip()[:900],
           (row.get("fn_sig") or "(not found)").strip(), lo, hi, body)
    )
    return [{"role": "system", "content": SYSTEM + RULES},
            {"role": "user", "content": user}]


def parse(text):
    start = text.find("{")
    while start != -1:
        depth = 0
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i + 1])
                    except Exception:
                        break
        start = text.find("{", start + 1)
    return None


FIELD_RE = {
    "verdict": r'"verdict"\s*:\s*"([a-z]+)"',
    "category": r'"category"\s*:\s*"([a-z_]+)"',
    "evidence_line": r'"evidence_line"\s*:\s*(\d+)',
    "evidence_quote": r'"evidence_quote"\s*:\s*"(.*?)"\s*,\s*"reason"',
    "reason": r'"reason"\s*:\s*"(.*)"\s*\}\s*$',
}


def repair(text):
    if not text or "{" not in text:
        return None
    out = {}
    for key, pattern in FIELD_RE.items():
        match = re.search(pattern, text, re.S)
        if not match:
            return None
        out[key] = int(match.group(1)) if key == "evidence_line" else match.group(1)
    return out


def slice_pairs(row):
    pairs = []
    for entry in row["slice"]:
        head, _, rest = entry.partition(":")
        if head.strip().isdigit():
            pairs.append((int(head), rest))
    return pairs


def snap(row, parsed):
    """Force evidence_line/evidence_quote onto a real line of the excerpt."""
    pairs = slice_pairs(row)
    quote = " ".join(str(parsed.get("evidence_quote") or "").split())
    for number, text in pairs:
        if quote and quote in " ".join(text.split()):
            parsed["evidence_line"] = number
            parsed["evidence_quote"] = quote
            return parsed
    best_n, best_q, best_len = None, "", 0
    for number, text in pairs:
        plain = " ".join(text.split())
        if not plain:
            continue
        for size in range(min(len(plain), len(quote)), 9, -1):
            hit = next((plain[i:i + size] for i in range(len(plain) - size + 1)
                        if quote and plain[i:i + size] in quote), None)
            if hit and size > best_len:
                best_n, best_q, best_len = number, hit, size
                break
    if best_n is not None:
        parsed["evidence_line"] = best_n
        parsed["evidence_quote"] = best_q
    else:
        lo, hi = row["slice_lines"]
        parsed["evidence_line"] = min(max(int(row["lines"][0]), lo), hi)
        parsed["evidence_quote"] = ""
    return parsed


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("inputs", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--model", default=None, help="Base model HuggingFace ID or local path")
    ap.add_argument("--batch", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--max-new", type=int, default=160)
    ap.add_argument("--abstain-hint", action="store_true")
    ap.add_argument("--constrain", action="store_true")
    args = ap.parse_args()

    torch.manual_seed(7608)
    rows = [json.loads(l) for l in args.inputs.read_text(encoding="utf8").splitlines() if l.strip()]
    if args.limit:
        rows = rows[:args.limit]

    model_id = resolve_model(args.model)
    local_only = Path(model_id).exists()
    tok = AutoTokenizer.from_pretrained(model_id, local_files_only=local_only, padding_side="left")
    config = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    model = AutoModelForCausalLM.from_pretrained(model_id, device_map="cuda", local_files_only=local_only,
                                                 quantization_config=config, dtype=torch.bfloat16,
                                                 attn_implementation="sdpa")
    if args.abstain_hint:
        global RULES
        RULES = RULES + HINT
    if args.adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, str(args.adapter))
    model.eval()
    generation = GenerationConfig(do_sample=False, num_beams=1, max_new_tokens=args.max_new,
                                  pad_token_id=tok.pad_token_id or tok.eos_token_id)

    started = time.time()
    done = 0
    with args.output.open("w", encoding="utf8") as out:
        for i in range(0, len(rows), args.batch):
            chunk = rows[i:i + args.batch]
            prompts = [tok.apply_chat_template(build(r), tokenize=False, add_generation_prompt=True)
                       for r in chunk]
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                      max_length=4096).to("cuda")
            with torch.inference_mode():
                gen = model.generate(**enc, generation_config=generation)
            texts = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
            for row, text in zip(chunk, texts):
                parsed = parse(text)
                if args.constrain:
                    parsed = parsed if isinstance(parsed, dict) else repair(text)
                    if isinstance(parsed, dict):
                        parsed = snap(row, parsed)
                rec = {"cid": row["cid"], "detector": row["detector"], "category": row["category"],
                       "contract_id": row["contract_id"], "slice_lines": row["slice_lines"],
                       "target_lines": row["lines"], "raw": text.strip(),
                       "parsed": parsed}
                out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            done += len(chunk)
            print("%d/%d %.1fs" % (done, len(rows), time.time() - started), flush=True)
    print("wrote", args.output, "rows", len(rows))


if __name__ == "__main__":
    main()
