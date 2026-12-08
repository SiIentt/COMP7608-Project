# COMP7608 · Trace Smart Contract Security Auditing System

> **Language:** English | [中文](README_zh.md)

**Trace** is a hybrid LLM + static-analysis security detection, alert triage, and automated repair system for Ethereum Solidity smart contracts. It combines **Slither + 14 static recall patterns (17 rule branches, including 4 local arithmetic checks)** as a high-recall foundation, a **4-bit QLoRA fine-tuned 7B triage model (`triage-lora-v5/epoch-1`)**, **nine whole-file / cross-file deterministic source-evidence cards (downgrade-only safety gate)**, a self-contained single-file **7B automated repair loop (`/api/patch`)**, and an on-demand **zero-shot 4-step mechanism CoT discovery endpoint (`/api/discover`)**.

## Results at a Glance

| Track / Metric | Benchmark & Scale | Key Result (Point / 95% Bootstrap CI) | Artifact |
|---|---|---|---|
| **RQ2 Main Triage Accuracy** | Revised gold `gold-v2` ($n=60$) | `R0` rules `0.6333` → `v5` alone `0.7500` → **Hybrid `0.9167`** (3-seed `0.8945 ± 0.0208`) | [scores-v5-seeds.json](results/triage-v1/scores-v5-seeds.json) |
| **RQ2 Out-of-Domain 0.8 Stability** | All-FP holdout `batch3` ($n=29$, FP suppression) | `v5` alone `0.4943 ± 0.2113` → **+9 Evidence Cards `0.8736 ± 0.0163`** `[0.7471, 0.9770]` | [scores-v5-seeds.json](results/triage-v1/scores-v5-seeds.json) |
| **RQ2 Safe-100 FP Suppression** | OZ v5 / Solmate / Solady (100 files / 42 alerts) | Model `52.38%` → **Hybrid `61.90%`** `[0.4762, 0.7619]`; true `confirmed` kept **`97.37%`** `[0.9211, 1.0000]` | [safe-100-scores.json](results/product-v1/safe-100-scores.json) |
| **RQ1 Arithmetic & Blind C4** | A7 (116) / OZ-150 / Code4rena (52 win) | Slither `0/116` → **Trace `115/116` (99.14%)**, OZ/Solmate `94%` zero-alert; C4 `base_ctx_cot` **`14/32` (`F1=0.6087 [0.4390, 0.7692]`, `0/20` FP)**; `detect-v7` 3-seed test `0.9738 ± 0.0073`, C4 `0.1875 ± 0.0765` (`0/52` JSON collapse) | [arith-coverage-scores.json](results/product-v1/arith-coverage-scores.json) · [c4-mvp-scores.json](results/product-v1/c4-mvp-scores.json) · [18-miss audit](results/product-v1/c4-missed-18-analysis.json) · [detect-v7-seeds.json](results/product-v1/detect-v7-seeds.json) |
| **RQ3 Automated Repair & EVM** | 30 targets (15 fixtures + 15 real contracts) | `trace_sc_retry1` compile **`26/30 (0.8667 [0.7333, 0.9667])`**, `py-evm` **`11/15 (0.7333 [0.5317, 0.9333])`**, genuine fix **`15/30 (0.5000 [0.3000, 0.6667])`** | [repair-rq3-scores.json](results/product-v1/repair-rq3-scores.json) |
| **Proposal §4.2 SWC Audit** | 206 `results/*.jsonl` + `triage_evidence` | **`0`** LLM-emitted SWC tokens; static mapping **`13/13 = 100%`** valid; **invented SWC ID rate `0.0%`** | [bootstrap-ci-summary.json](results/product-v1/bootstrap-ci-summary.json) |

## Quick Navigation

| Purpose | Entry Point |
|---|---|
| **Setup & Run on Your Own GPU** | [**Setup & User Guide (`SETUP_GUIDE.md`)**](SETUP_GUIDE.md) · [中文部署指南 (`SETUP_GUIDE_zh.md`)](SETUP_GUIDE_zh.md) · [Dependencies (`requirements.txt`)](requirements.txt) · [GPU Config (`gpu_config.py`)](gpu_config.py) |
| **Web Review Workbench & Offline Eval Panel** | [Web Server (`product_server.py`)](product_server.py) · [16-Section / 96-Row Offline Eval Snapshot](results/product-v1/eval-report.html) · [Product Architecture & Limits](results/product-v1/README.md) · [JSON Schema](results/product-v1/schema.md) |
| **Benchmark Summaries & Metrics** | [Metrics Panel (`eval-panel.json`)](results/product-v1/eval-panel.json) · [Bootstrap CIs & SWC Audit (`bootstrap-ci-summary.json`)](results/product-v1/bootstrap-ci-summary.json) · [Ablation Scores (`scores-v5-ablations.json`)](results/triage-v1/scores-v5-ablations.json) · [P5 Matrix (`matrix-summary.json`)](results/triage-v1/matrix-summary.json) · [P5 Ablation (`ablation-summary.json`)](results/triage-v1/ablation-summary.json) |
| **Automated Tests & Verification** | [Zero-GPU Core Unit Tests (`tests/test_trace_core.py`)](tests/test_trace_core.py) · [15-Pair In-Process EVM Regression (`repair_evm_tests.py`)](repair_evm_tests.py) · [Eval Panel Builder (`build_eval_panel.py`)](build_eval_panel.py) · [Bootstrap CI & SWC Audit (`scripts/compute_bootstrap_ci.py`)](scripts/compute_bootstrap_ci.py) |
| **Benchmarks & Reference Scripts** | [Proposal](Proposal-3036842674+3036842791+3036840951+3036842179+3036842583+3036841539.pdf) · [A4 Frozen Split (`DATA_CARD.md`)](data/frozen/a4-v1/DATA_CARD.md) · [Training & RQ3 Scripts (`scripts/`)](scripts/) |
| **Built-in Demo Contracts & Snapshots** | [4 Built-in One-Click Examples (`demo/examples/`)](demo/README.md) · [Reentrancy Export Snapshot](results/product-v1/demo-backup/reentrancy_insecure-report.html) · [Arithmetic Export Snapshot](results/product-v1/demo-backup/insecure_transfer-report.html) |

## Quickstart (Local CUDA GPU or Zero-GPU Offline Mode)

> **Environment Note:** Run all commands below inside a Python 3.10 virtual environment matching [`requirements.txt`](requirements.txt) (see [SETUP_GUIDE.md](SETUP_GUIDE.md) for CUDA PyTorch or zero-GPU minimal installs). Running with a bare system Python without `eth-tester` / `slither-analyzer` will raise `ModuleNotFoundError`.

```bash
# 0) Clone the repository, activate a Python 3.10 venv with requirements.txt installed, and check readiness
git clone https://github.com/SiIentt/COMP7608-Project.git
cd COMP7608-Project
# python -m venv .venv && source .venv/bin/activate   # Windows PowerShell: .\.venv\Scripts\Activate.ps1
# pip install -r requirements.txt                    # See SETUP_GUIDE.md for CUDA PyTorch / CPU-only installs
python -B gpu_config.py --check

# 1) Launch Web UI (automatically uses local CUDA GPU when available; http://127.0.0.1:7630/)
TRACE_EXEC_MODE=local python -B product_server.py --port 7630

# 2) Pure CPU / zero-GPU quick experience (runs Slither + all 9 deterministic evidence cards; open http://127.0.0.1:7630/ to try the 4 built-in examples)
python -B product_server.py --port 7630 --no-model

# 3) Run zero-GPU behavior tests and 15-pair py-evm attack regression
python -B -m unittest discover -s tests -v
python -B repair_evm_tests.py
```

- **Model Weights & Cross-Platform Portability**: [gpu_config.py](gpu_config.py) switches cleanly between a **local CUDA GPU** and any **remote SSH GPU** without editing code. Large binary weights (`>100 MB`) are excluded from Git via `.gitignore`: download [`triage-lora-v5-2026-11-29.tar.gz`](https://github.com/SiIentt/COMP7608-Project/releases/download/v1.0/triage-lora-v5-2026-11-29.tar.gz) (285 MB, from [Release `v1.0`](https://github.com/SiIentt/COMP7608-Project/releases/tag/v1.0)) into `results/adapters-backup/` (auto-unpacked into `adapters/` on first local run). The base model defaults to `Qwen/Qwen2.5-Coder-7B-Instruct` (override with `TRACE_BASE_MODEL`). See [SETUP_GUIDE.md](SETUP_GUIDE.md) for step-by-step Linux/Windows instructions.
- **Repository Structure Note**: Production pipeline, Web UI server, and evaluation entry points sit in the root directory; training and RQ3 benchmark scripts live in `scripts/`; unit tests and fixtures live in `tests/` and `results/product-v1/fixtures-repair/`; pre-built offline HTML snapshots (`eval-report.html`, `demo-backup/*.html`) and reproducible benchmark JSON summaries are included directly under `results/`.
