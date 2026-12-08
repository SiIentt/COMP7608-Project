"""QLoRA fine-tune of the 7B triage adapter on build_triage_train.py output."""
import argparse
import json
import math
import os
import random
import time
from pathlib import Path

import numpy as np
import torch
from peft import LoraConfig, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

LEGACY_MODEL = Path("/root/models/models/Qwen--Qwen2.5-Coder-7B-Instruct/snapshots/master")
DEFAULT_MODEL = "Qwen/Qwen2.5-Coder-7B-Instruct"
TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]


def resolve_model(explicit=""):
    val = (explicit or os.environ.get("TRACE_BASE_MODEL", "")).strip()
    if val:
        return val
    return str(LEGACY_MODEL) if LEGACY_MODEL.exists() else DEFAULT_MODEL


def set_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("data", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--model", default="", help="HuggingFace repo ID or local base-model snapshot path")
    ap.add_argument("--rank", type=int, default=32)
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--accum", type=int, default=4)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--limit-len", type=int, default=4096)
    ap.add_argument("--seed", type=int, default=None, help="fixed random seed for reproducible multi-seed runs")
    args = ap.parse_args()

    if args.seed is not None:
        set_seed(args.seed)

    model_id = resolve_model(args.model)
    local_only = Path(model_id).exists()
    rows = [json.loads(l) for l in args.data.read_text(encoding="utf8").splitlines() if l.strip()]
    tok = AutoTokenizer.from_pretrained(model_id, local_files_only=local_only)
    config = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                bnb_4bit_quant_storage=torch.bfloat16,
                                bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    base = AutoModelForCausalLM.from_pretrained(model_id, device_map="cuda", local_files_only=local_only,
                                                quantization_config=config, dtype=torch.bfloat16,
                                                attn_implementation="sdpa")
    model = get_peft_model(base, LoraConfig(r=args.rank, lora_alpha=args.rank * 2, lora_dropout=0.05,
                                            bias="none", task_type="CAUSAL_LM", target_modules=TARGETS))
    model.train()

    encoded = []
    for row in rows:
        prompt = tok.apply_chat_template(row["messages"], tokenize=False, add_generation_prompt=True)
        full = prompt + row["answer"] + tok.eos_token
        ids = tok(full, add_special_tokens=False)["input_ids"][: args.limit_len]
        head = len(tok(prompt, add_special_tokens=False)["input_ids"])
        labels = [-100] * min(head, len(ids)) + ids[min(head, len(ids)):]
        encoded.append((ids, labels))
    print("rows", len(encoded), "tokens", sum(len(i) for i, _ in encoded), "max", max(len(i) for i, _ in encoded), flush=True)

    opt = torch.optim.AdamW((p for p in model.parameters() if p.requires_grad), lr=args.lr, weight_decay=0.01)
    steps = math.ceil(len(encoded) / args.accum) * args.epochs
    scheduler = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / 10) * (0.5 * (1 + math.cos(math.pi * s / steps))))
    started = time.time()
    step = 0
    for epoch in range(args.epochs):
        order = sorted(range(len(encoded)), key=lambda i: len(encoded[i][0]))
        for i in range(0, len(order), args.accum):
            group = order[i:i + args.accum]
            losses = []
            for idx in group:
                ids, labels = encoded[idx]
                batch = torch.tensor([ids], device="cuda")
                target = torch.tensor([labels], device="cuda")
                loss = model(input_ids=batch, labels=target).loss
                (loss / len(group)).backward()
                losses.append(loss.item())
            opt.step()
            scheduler.step()
            opt.zero_grad(set_to_none=True)
            step += 1
            if step % 10 == 0 or step == steps:
                print(json.dumps({"step": step, "steps": steps, "loss": round(sum(losses) / len(losses), 5),
                                  "ms": round((time.time() - started) * 1000)}), flush=True)
    dest = args.output / "epoch-1"
    model.save_pretrained(dest, save_embedding_layers=False)
    cfg_out = {
        "model": model_id, "rank": args.rank, "alpha": args.rank * 2,
        "epochs": args.epochs, "accum": args.accum, "learning_rate": args.lr,
        "limit_len": args.limit_len, "seed": args.seed,
        "rows": len(encoded), "steps": steps,
        "seconds": round(time.time() - started, 1),
    }
    (args.output / "training_config.json").write_text(json.dumps(cfg_out, indent=2) + "\n")
    print("saved", dest, flush=True)


if __name__ == "__main__":
    main()
