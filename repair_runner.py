"""Batch greedy patch generation on GPU using Qwen2.5-Coder-7B-Instruct (4-bit NF4)."""
import argparse
import json
import os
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--model", default=None, help="Base model HuggingFace ID or local path")
    parser.add_argument("--max-new-tokens", type=int, default=1600)
    parser.add_argument("--batch", type=int, default=1)
    args = parser.parse_args()

    rows = [json.loads(line) for line in args.input.read_text(encoding="utf-8").splitlines() if line.strip()]
    model_id = resolve_model(args.model)
    local_only = Path(model_id).exists()
    tok = AutoTokenizer.from_pretrained(model_id, local_files_only=local_only, padding_side="left")
    bnb = BitsAndBytesConfig(
        load_in_4bit=True, bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True,
    )
    model = AutoModelForCausalLM.from_pretrained(
        model_id, local_files_only=local_only, quantization_config=bnb, device_map="cuda",
        dtype=torch.bfloat16, attn_implementation="sdpa",
    )
    model.eval()
    generation = GenerationConfig(
        do_sample=False, num_beams=1, max_new_tokens=args.max_new_tokens,
        pad_token_id=tok.pad_token_id or tok.eos_token_id,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    done = 0
    with args.output.open("w", encoding="utf-8") as handle:
        for i in range(0, len(rows), args.batch):
            chunk = rows[i:i + args.batch]
            t0 = time.time()
            prompts = [tok.apply_chat_template(r["messages"], tokenize=False, add_generation_prompt=True) for r in chunk]
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True, max_length=6144).to("cuda")
            prompt_len = int(enc["input_ids"].shape[1])
            with torch.inference_mode():
                out_ids = model.generate(**enc, generation_config=generation)
            elapsed = time.time() - t0
            per_item_s = round(elapsed / len(chunk), 2)
            gen_slice = out_ids[:, prompt_len:]
            texts = tok.batch_decode(gen_slice, skip_special_tokens=True)
            for row, text, g_ids, attn in zip(chunk, texts, gen_slice, enc["attention_mask"]):
                p_tok = int(attn.sum().item())
                pad_id = tok.pad_token_id if tok.pad_token_id is not None else tok.eos_token_id
                c_tok = int((g_ids != pad_id).sum().item())
                rec = {
                    "id": row["id"],
                    "response": text,
                    "seconds": per_item_s,
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                }
                handle.write(json.dumps(rec, ensure_ascii=False) + "\n")
            handle.flush()
            done += len(chunk)
            print(f"{done}/{len(rows)} {elapsed:.1f}s", flush=True)


if __name__ == "__main__":
    main()
