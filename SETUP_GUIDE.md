# Trace Smart Contract Auditing System — Setup & User Guide (Local GPU Deployment)

> **Language:** English | [中文](SETUP_GUIDE_zh.md)

This guide is intended for instructors, graders, and developers who want to deploy and run **Trace** end-to-end on their **own NVIDIA GPU workstation/server** (Linux or Windows). All hardcoded remote hosts have been removed via [gpu_config.py](gpu_config.py): without modifying source code, Trace automatically selects a local CUDA GPU (or optionally a remote SSH GPU or zero-GPU CPU offline mode).

---

## 0. Zero-Setup Offline Viewing (No Installation Required)

To inspect the full benchmark results and sample interactive reports immediately in any browser, open these **self-contained offline HTML snapshots**:

- **Full Evaluation Panel (16 Sections / 96 Rows)**: [results/product-v1/eval-report.html](results/product-v1/eval-report.html)
- **Live GPU Review Export (`reentrancy_insecure.sol`)**: [results/product-v1/demo-backup/reentrancy_insecure-report.html](results/product-v1/demo-backup/reentrancy_insecure-report.html)
- **Arithmetic Evidence Card Export (`insecure_transfer.sol`)**: [results/product-v1/demo-backup/insecure_transfer-report.html](results/product-v1/demo-backup/insecure_transfer-report.html)

---

## 1. Hardware & Software Requirements

| Component | Recommended | Minimum Notes |
|---|---|---|
| **GPU (required for 7B inference)** | NVIDIA CUDA GPU with ≥ **12 GB** VRAM (RTX 3060 12G / 3090 / 4090 / A100 / L40; Ampere+ natively supports `bfloat16`) | 4-bit NF4 `Qwen2.5-Coder-7B-Instruct` uses ~**5.2 GB** weights (~**8–12 GB** peak); use `--batch 1` on 8 GB GPUs or `--no-model` on CPU-only hosts |
| **Python** | **Python 3.10** (tested `3.10.2` / `3.10.12`) | `pip` + `venv` or `conda` |
| **Disk Space** | ≥ **20 GB** free | Base model ~`14.2 GB` (HF cache) + LoRA adapter `285 MB` + `solc` compilers |
| **OS** | **Linux (Ubuntu 22.04 tested)** or **Windows 10/11** | [triage_scan.py](triage_scan.py) resolves compilers and `slither` cross-platform |

---

## 2. Local GPU Quickstart (Step 0–Step 5)

> Run all commands below from the project root directory (containing `product_server.py`).

### Step 0 — Clone Repository

```bash
git clone https://github.com/SiIentt/COMP7608-Project.git
cd COMP7608-Project
```

### Step 1 — Create Python 3.10 Environment & Install Dependencies

**Linux (conda or venv):**

```bash
conda create -n trace python=3.10 -y
conda activate trace
pip install torch --index-url https://download.pytorch.org/whl/cu124
pip install -r requirements.txt
```

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install torch --index-url https://download.pytorch.org/whl/cu124
pip install -r requirements.txt
```

> Note: To run only static analysis + the 9 deterministic evidence cards (`--no-model`), you may skip `torch`/`bitsandbytes` and install only `slither-analyzer==0.11.6`, `solc-select`, `eth-tester`, `py-evm`, and `web3`.

---

### Step 2 — Install Solidity Compilers (`solc`)

[triage_scan.py](triage_scan.py) automatically matches and switches `solc` versions from each file's `pragma solidity`:

- **Linux (recommended)**: install commonly used compiler versions via `solc-select` (`triage_scan.py` discovers `~/.solc-select/artifacts/solc-*/solc-*` and `PATH` automatically):

```bash
solc-select install 0.4.9 0.4.24 0.4.25 0.4.26 0.5.17 0.8.0 0.8.10 0.8.20
```

- **Windows**: `solc-select` works on Windows as well, or cached `solc.exe` builds placed in `results/a6/compilers/<version>/solc.exe` are picked up automatically (and mirrored to a temporary ASCII folder if the workspace path contains non-ASCII characters).

---

### Step 3 — Prepare Base Model & Fine-Tuned LoRA Adapter

1. **Fine-tuned Triage Adapter (`triage-lora-v5/epoch-1`)**
   - Because `.tar.gz` archives exceed GitHub's 100 MB per-file Git limit, download [`triage-lora-v5-2026-11-29.tar.gz`](https://github.com/SiIentt/COMP7608-Project/releases/download/v1.0/triage-lora-v5-2026-11-29.tar.gz) (~285 MB, from [Release `v1.0`](https://github.com/SiIentt/COMP7608-Project/releases/tag/v1.0)) into `results/adapters-backup/`:

```bash
mkdir -p results/adapters-backup adapters
curl -L -o results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz https://github.com/SiIentt/COMP7608-Project/releases/download/v1.0/triage-lora-v5-2026-11-29.tar.gz
tar -xzf results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz -C adapters
```

   - **On first local GPU run, `gpu_config.py` also auto-extracts `results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz` into `adapters/triage-lora-v5/epoch-1`** if you skipped the manual `tar` step.

2. **Base Model (`Qwen/Qwen2.5-Coder-7B-Instruct`)**
   - Downloaded automatically by `transformers` on first inference (~14.2 GB).
   - **Mirror or local snapshot**:
     - Use a HuggingFace mirror if needed: `export HF_ENDPOINT=https://hf-mirror.com`
     - Or point `TRACE_BASE_MODEL` to a pre-downloaded local directory for 100% offline inference:

```bash
export TRACE_BASE_MODEL=/path/to/Qwen2.5-Coder-7B-Instruct
```

---

### Step 4 — 2-Second Environment Readiness Self-Check

Verify Python packages, CUDA GPU visibility, `slither`, `solc` pragma coverage for all 4 built-in examples, and the `triage-lora-v5` adapter with **zero VRAM allocation**:

```bash
python -B gpu_config.py --check
```

Add `--json` for machine-readable output. Any missing item prints an exact 1-line fix command.

---

### Step 5 — Launch the Web Workbench & Walkthrough

**Linux:**

```bash
export TRACE_EXEC_MODE=local
python -B product_server.py --port 7630
```

**Windows PowerShell:**

```powershell
$env:TRACE_EXEC_MODE = "local"
python -B product_server.py --port 7630
```

> **Remote headless Linux GPU / container tip**: the server binds to `127.0.0.1:7630` by default (pass `--host 0.0.0.0` to expose on LAN/container interfaces). From your laptop, forward port 7630 over SSH:
> ```bash
> ssh -N -L 7630:127.0.0.1:7630 <user>@<your-gpu-server>
> ```
> Then open `http://127.0.0.1:7630/` (main audit workbench) and `http://127.0.0.1:7630/eval` (16-section / 96-row evaluation panel) in your browser.

**Interactive Web UI Walkthrough:**
1. Try the **4 one-click built-in examples** at the top:
   - `reentrancy_insecure.sol` (`0.5.17 · reentrancy`)
   - `CompletionRate.sol` (`0.8.20 · divide-before-multiply`)
   - `blackjack.sol` (`0.4.9 · 6 multi-detector alerts`)
   - `insecure_transfer.sol` (`0.4.10 · pre-0.8 integer overflow`, showcasing the 9th `arithmetic_safety` evidence card)
2. Upload any single `.sol` file or `.zip` project to inspect the three triage columns (`Worth fixing` / `Needs context` / `Suspect FP`), the 9 deterministic source-evidence cards, mitigation steps, collapsible **SWC Registry & `gold-v2` Precedent** drawers, and **Export JSON / HTML**.
3. Click **`Generate candidate patch (7B)`** (`POST /api/patch`) inside an alert card to synthesize a self-contained single-file fix, verify `solc` compilation + Slither alert clearing + public ABI preservation, inspect the unified diff, and download the patched `.sol`.
4. Click **`Run pure 7B CoT scan`** (`POST /api/discover`, `single_stage`) at the bottom to run zero-shot 4-step mechanism auditing independently of Slither.

---

## 3. CLI Verification & Reproducible Commands

```bash
# 1) Single-file CLI (local GPU triage + 9 evidence cards)
TRACE_EXEC_MODE=local python -B run_pipeline.py demo/examples/reentrancy_insecure.sol --out results/product-v1/out

# 2) Single-file CLI (CPU-only offline mode: Slither + deterministic evidence cards only)
python -B run_pipeline.py demo/examples/CompletionRate.sol --out results/product-v1/out --no-model

# 3) Multi-file project mode (resolves vendored imports & cross-file inherited guards)
TRACE_EXEC_MODE=local python -B run_pipeline.py <project-dir> --project --name MyProject --out results/product-v1/out

# 4) Pure 7B CoT prompt dry-run (zero GPU)
python -B discover_cot.py --dry-run demo/examples/reentrancy_insecure.sol

# 5) RQ3 15-pair in-process py-evm behavioral attack regression (zero GPU: vuln 0/15 vs patched 15/15)
python -B repair_evm_tests.py

# 6) Core unit tests covering all 9 evidence cards, arithmetic filters, & gpu_config (zero GPU)
python -B -m unittest discover -s tests -v

# 7) Regenerate eval-panel.json & offline eval-report.html from stored JSON scores (zero GPU)
python -B build_eval_panel.py
```

---

## 4. Environment Variable Reference

| Variable | Default | Description |
|---|---|---|
| `TRACE_EXEC_MODE` | Auto (`local` if CUDA present and `TRACE_SSH_HOST` unset) | Set `local` for local CUDA or `ssh` for remote SSH execution |
| `TRACE_BASE_MODEL` | Auto (`Qwen/Qwen2.5-Coder-7B-Instruct` or legacy local path) | Local snapshot path or HuggingFace repo ID |
| `TRACE_ADAPTER` | `triage-lora-v5/epoch-1` | LoRA adapter path relative to `adapters/` (auto-unpacked from `.tar.gz`) |
| `TRACE_DISCOVER_MODE` | `single_stage` | `POST /api/discover` mode (locked to validated zero-shot 4-step CoT) |
| `REVIEW_SLITHER` | Auto-detected from venv / `PATH` | Explicit path to `slither` executable if outside active venv |
| `REVIEW_SOLC_CACHE` | OS temp dir / local cache | ASCII compiler mirror directory when workspace path has non-ASCII chars |
| `TRACE_SSH_HOST` | Empty (no personal host configured) | `<user>@<gpu-host>` only when choosing remote SSH execution |
| `TRACE_SSH_PORT` | `22` | Remote SSH port |
| `TRACE_REMOTE_DIR` | `/root/comp7608-a4-v1` | Remote working directory |
| `TRACE_REMOTE_PY` | `python3` | Remote Python interpreter path |

---

## 5. Troubleshooting

1. **`"no local compiler builds this file"` from Slither / `solc`**: install matching pragma versions via `solc-select install <ver>` (Step 2) and re-check with `python -B gpu_config.py --check`.
2. **Slow/blocked HuggingFace download**: set `HF_ENDPOINT=https://hf-mirror.com` or pre-download and pass `TRACE_BASE_MODEL=/path/to/Qwen2.5-Coder-7B-Instruct`.
3. **CUDA Out of Memory (e.g., 8 GB VRAM)**: pass `--batch 1` on CLI (`run_pipeline.py ... --batch 1`) or launch `python -B product_server.py --no-model`.
4. **Older NVIDIA architectures (V100 / T4 / RTX 20-series, Compute Capability < 8.0) rejecting `bfloat16`**: change `torch.bfloat16` to `torch.float16` in `triage_runner.py`, `repair_runner.py`, and `discover_cot_runner.py`.
5. **CPU-only workstation**: launch `python -B product_server.py --port 7630 --no-model` or view [results/product-v1/eval-report.html](results/product-v1/eval-report.html) offline.

---

## 6. Core Repository Inventory

- **Product Runtime & Eval Modules**: `product_server.py`, `run_pipeline.py`, `gpu_config.py`, `triage_scan.py`, `triage_candidates.py`, `triage_checks.py`, `triage_flow.py`, `triage_advice.py`, `triage_evidence.py`, `recall_patterns.py`, `project_intake.py`, `source_index.py`, `report_html.py`, `repair_patch.py`, `repair_evm_tests.py`, `discover_cot.py`, `triage_runner.py`, `repair_runner.py`, `discover_cot_runner.py`, `build_eval_panel.py`
- **Offline Benchmark Construction Reference Scripts** (require raw corpora under `data/raw/` when rebuilding splits from scratch): `make_windows_7b.py`, `freeze_a4.py`, `eval_a5.py`, `run_a6.py`, `score_a6.py`, `score_a7.py`
- **Training, CI/SWC & RQ3 Helpers + Tests**: `scripts/` (`train_triage.py`, `build_repair_bench.py`, `score_repair_rq3.py`, `compute_bootstrap_ci.py`), `tests/test_trace_core.py` (with self-contained `tests/fixtures/`)
- **Docs & Config**: `README.md` / `README_zh.md`, `SETUP_GUIDE.md` / `SETUP_GUIDE_zh.md`, `requirements.txt`, `.gitignore`
- **Model Weights (GitHub Release)**: `results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz` (production triage adapter; `detect-v7-lite-2026-12-04.tar.gz` research reference)
- **Web UI, Eval Panel & Artifacts**: `results/product-v1/` (`product.html`, `eval.html`, `eval-report.html`, `eval-panel.json`, `demo-backup/`, `fixtures-repair/`, summary JSONs, bilingual docs), `results/triage-v1/` (runtime precedent JSONLs & score JSONs), `results/a6/detector-mapping.json`
- **Built-in Examples & Frozen Benchmarks**: `demo/examples/` (4 built-in one-click examples), `data/frozen/a4-v1/`
