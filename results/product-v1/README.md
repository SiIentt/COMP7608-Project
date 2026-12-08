# Product path v1 — upload one .sol, get a three-column review

> **Language:** English | [中文](README_zh.md)

> Note: See [`schema.md`](schema.md), [`eval-panel.json`](eval-panel.json), and [`bootstrap-ci-summary.json`](bootstrap-ci-summary.json) for data contracts and reproducible metric summaries.

Everything here runs locally except the model call (auto-selected via `gpu_config.py`: local CUDA GPU by default when available, SSH remote GPU, or `--no-model` offline mode).

## Run it

    python -B product_server.py --port 7630
    # then open http://127.0.0.1:7630/ (or http://127.0.0.1:7630/eval for the evaluation panel)

The page ships four one-click example contracts via /api/examples (`reentrancy_insecure.sol`, `CompletionRate.sol`, `blackjack.sol`, `insecure_transfer.sol`), top Export JSON / HTML actions, collapsible E-section drawers (SWC definition links to swcregistry.io + nearest labelled precedents from gold-v2.jsonl with evidence IDs), an in-panel "Generate candidate patch (7B)" action (POST /api/patch) that generates a self-contained patch, verifies solc compilation / Slither alert clearing / ABI preservation, renders the unified diff, and lets you download the patched .sol, plus an on-demand "Run pure 7B CoT scan" drawer (`POST /api/discover`, `single_stage`).

CLI without the web UI:

    python -B run_pipeline.py path\to\file.sol --out results/product-v1/out

## What a run does

1. Slither 0.11.6 (local) scans the file; `triage_scan.py` matches the compiler from the pragma via
   `solc-select` / `PATH` (or an optional local `results/a6/compilers` cache).
2. Detector names are mapped to the six benchmark categories; each alert becomes one candidate
   with a +/-8 line slice and the enclosing function signature.
3. The candidates are scored on the configured CUDA GPU (local by default via `gpu_config.py`, or an optional SSH remote GPU) by `triage-lora-v5` (Qwen2.5-Coder-7B + LoRA r32) with post-hoc constraint repair; the verdicts come back as JSONL. The active adapter is configured via `TRACE_ADAPTER` in `gpu_config.py` (default `triage-lora-v5/epoch-1`, archived under GitHub Release `v1.0`).
4. triage_advice.py turns detector + category + verdict into worth_fixing / needs_context /
   suspect_false_positive plus a three-step fix.
5. triage_flow.py reads the whole file (not the slice) and records one deterministic evidence card.
   Nine kinds by detector: arbitrary-send -> where the money goes (transfer line, recipient
   declaration, every assignment, who can make them); reentrancy -> the call line, the guard if any,
   and every state write in the same function, in order; unchecked -> the call line, where the return
   value was captured, and whether anything checked it; tx-origin -> the comparison line and whether
   it is the account or the contract; timestamp -> deadline comparison or stored value; calls-loop ->
   loop bound is constant or caller-supplied; unchecked ERC-20 transfer -> return checked, balance
   checked, or ignored, resolving the token implementation through imports when the file alone does
   not answer it; divide-before-multiply -> constant scale, rounding by design, yul division, or
   runtime division; arithmetic_safety -> pre-0.8 unguarded arithmetic, SafeMath/require guard,
   >=0.8 unchecked { } block, unchecked div-by-zero, or narrowing cast. A card that contradicts the alert (recipient fixed at deploy, nonReentrant guard,
   return value already checked, token reverts on failure, SafeMath/0.8 checked arithmetic) downgrades confirmed to insufficient; the
   rest explain the alert. The same record is the evidence panel on the page and in the exported HTML.
6. The merged report is what product.html renders, and what /api/report/<job>.json returns.
   /api/report/<job>.html returns the same report as a standalone HTML page (report_html.py),
   which is the artefact to hand to a reader who does not have the server running.

## Interface language (en / zh)

The page ships both languages. The gear button in the header opens Settings, where `English` /
`中文` switches every interface string: headings, status line, stat cards, filter chips, verdict
badges, panel titles, the fix-advice body (why / steps / effort) and the known-issue notes.

- Default comes from `navigator.language` (zh* -> Chinese, otherwise English); the choice is
  stored in `localStorage["trace.lang"]` and survives reloads.
- Text produced by the model or the benchmark stays in the language it was produced in: the
  verdict reason, the evidence quote, the labelled precedent, the SWC definition and the
  accepted-fix template are still English. Settings says so.
- The report JSON carries both: `findings[].advice` keeps the English keys for
  report_html.py and old reports, and adds `advice.i18n.en` / `advice.i18n.zh`
  (`label`, `why`, `how`).

## Verified Solidity Pragma Families

| file | solc | alerts | verdicts | round trip |
| --- | --- | --- | --- | --- |
| demo/examples/CompletionRate.sol | 0.8.20 | 1 | 1 likely | 20.9 s |
| reentrancy/0x01f8c4e3...9d3f.sol | 0.4.26 | 1 | 1 confirmed | 20.8 s |
| demo/examples/reentrancy_insecure.sol | 0.5.17 | 1 | 1 confirmed | 22.3 s |
| demo/examples/blackjack.sol | 0.4.9 | 6 | 6 confirmed | 21.2 s |

Browser check: page loads from ?job=<id>, three panels render, evidence line is highlighted in the
source excerpt, filter chips and arrow-key navigation work, console stays empty.

## Known Limitations

- Single-file upload limit: no imports, <= 64 KB, <= 1200 lines (contracts with imports use the `.zip` project upload described below).
- Arithmetic coverage supplement: Slither has no built-in integer-overflow detector (0/116 on A7); Trace supplements arithmetic locally via `recall_patterns.py` (pre-0.8 unguarded arithmetic, `>=0.8` `unchecked { }` blocks excluding `++i` loop counters, narrowing casts, and unchecked div-by-zero) plus the 9th deterministic card `arithmetic_safety` (`triage_flow.py`), achieving **115/116** on A7, **15/15** on SmartBugs `arithmetic`, and **94.0% clean** (141/150) on OZ/Solmate 0.8 (`results/product-v1/arith-coverage-scores.json`).
- The model still writes a template sentence as its reason ("The excerpt carries the flagged
  construct ... and the following lines show its consequence"), so the reason column is the
  weakest part of the report; the evidence line and quote are the trustworthy fields.
- 29 of 34 model-side `tx.origin` insufficients in the offline pool were shown to be wrong (deterministic `origin_check` mitigates this); model-only insufficient verdicts should still be reviewed manually.
- Independent model discoveries (the tool-missed column) are still the weakest line: on the
  Code4rena blind set the fine-tuned detect-v7 adapter reports 6 of 32 audited functions (`s7608`; 3-seed mean 6.0/32, range 3–9/32, 0–6/20 unlabelled FP, 0/52 JSON collapse across all 3 seeds, see [detect-v7-seeds.json](detect-v7-seeds.json)). Zero-shot `base_ctx_cot` (`POST /api/discover`,
  `single_stage`) reaches 14 of 32 window hits (7/32 mechanism-aligned, 0/20 FP), yet standalone
  discovery stays labeled `experimental`; see [c4-mvp-scores.json](c4-mvp-scores.json) & [c4-missed-18-analysis.json](c4-missed-18-analysis.json).

## Offline Degradation (No GPU)

- gpu_config.gpu_reachable() checks local CUDA availability (in `local` mode) or opens a 4 s TCP
  socket to `$TRACE_SSH_HOST:$TRACE_SSH_PORT` (in `ssh` mode), failing cleanly in seconds when no
  GPU is configured or reachable instead of hanging on ssh timeouts (measured: whole run 5.5 s).
- The report still renders: alerts keep verdict "unparsed", counts.unjudged counts them, the page
  prints a banner saying the list is Slither output only, and the fix panel is relabelled
  "unreviewed" with three manual-verification steps instead of pretending the alert was dismissed.
- The HTML export carries the same banner, so a screenshot of an offline run cannot be mistaken
  for a model-judged one.

## Independent discovery panel (experimental)

- `model.discoveries` is produced by `recall_patterns.py` + `triage-lora-v5` on auto-review, and the UI additionally exposes an on-demand pure-7B zero-shot CoT scan button (`POST /api/discover` via `discover_cot.py`, locked to `single_stage` = `base_ctx_cot`, 14/32 pos & 0/20 FP on Code4rena blind-v2; `two_stage` Critic rejected 25/25 candidates and stays disabled by default).
- Reference detection adapter is `detect-v7` (3-seed `7608/7609/7610` in [detect-v7-seeds.json](detect-v7-seeds.json)): a4-v1 in-budget validation 3-seed mean 0.9872 ± 0.0029 (`7608`: 0.9868, P 0.9530), frozen
  test 3-seed mean 0.9738 ± 0.0073, P 0.9842 ± 0.0059 (`7608`: 0.9714, P 0.9796). On the Code4rena blind set it averages 6.0 of 32 audited functions (3–9/32) with 2.0 of
  20 unlabelled windows (0–6/20), and 0 of 52 outputs collapse to a JSON array across all 3 seeds (v6 collapsed 49 of 52).
- It stays experimental on purpose: on average 44 of 52 blind windows come back as NONE, so the UI keeps this column labeled `experimental`.

## Evaluation panel (live route + offline snapshot)

- product_server.py serves the evaluation panel at GET /eval (linked in the header), and the same self-contained snapshot results/product-v1/eval-report.html opens directly from disk (file://) with zero console errors.
- Regenerate with: python build_eval_panel.py — it writes results/product-v1/eval-panel.json and the HTML snapshot; data comes from build_eval_panel.build(), which only reads stored JSON: no model call, no GPU.
- The page covers 16 sections (96 rows) over results/: triage gold / revised gold-v2 / modern 0.8 batches / triage v5 / 3-seed variance / `triage_v5_ablations` (`rank 8 vs 32`, `25%/50%/100%`, & `injected vs real vs both` data mixture) / `safe_100` (100 audited standard-library safe contracts, 61.90% FP suppression) / held-out / leave-contract-out / negative-heavy / distractor / kappa / model-only discovery (`detect-v7` 3-seed `7608/7609/7610` rows) / `c4_mvp` (10-arm Code4rena 52-window paradigm shift) / `repair_rq3` (30-target 5-arm patch generation & py-evm verification) / `proposal_ci_swc` (Proposal §4.2 item-level 95% bootstrap CIs & 0% invented SWC ID audit in `bootstrap-ci-summary.json`). Every row names its source file and mtime.

## Upload a whole project (.zip)

One .sol is no longer the only entry point: the page now accepts a .zip of a project, and the CLI
has a project mode over a directory.

    python -B run_pipeline.py path\to\project --project --name MyProject --out results/product-v1/out

What the project mode does, in order:

1. project_intake.py walks the archive (or directory), reads imports and pragmas, and resolves
   project-local imports (plus optional vendored trees under data/raw/era08 when present:
   forge-std, hardhat/console.sol, @openzeppelin/contracts, solmate, solady).
2. It picks up to --max-targets (default 12) compilable files, skipping node_modules, test, script,
   build output and vendored directories. Every target is compiled with the shared compiler cache.
3. Slither runs per target; alerts become candidates exactly as in single-file mode.
4. Pattern recall (recall_patterns.py) still runs on every .sol in the project, including files that
   failed to compile, so a project that cannot be built still gets its unchecked-ERC20-transfer,
   missing-access-control and similar sites proposed and judged.
5. Every finding carries source_file, and merged.by_file aggregates per file.

Exit codes: 0 clean run, 2 nothing scannable, 3 report written but at least one file did not build.
A failed build is reported per file (path + readable reason) and never produces a traceback; the
page shows the reason and keeps the recall findings that do not need bytecode.

Zip limits (project_intake.py): 20 MB archive, 80 MB uncompressed, 4000 entries, 400 .sol files,
1 MB per file; absolute paths and .. members are rejected (zip-slip), symlinks are skipped.

Known limits: a bare openzeppelin/ import prefix has no remap; a project pinned below the vendored
OpenZeppelin pragma (for example B05 at 0.8.11 against OZ v5 ^0.8.20) cannot be built here, and the
report says so instead of guessing.

## Running on your own GPU (Local CUDA or Remote SSH)

All model entrypoints (`run_pipeline.py`, `repair_patch.py`, `discover_cot.py`, `product_server.py`)
share `gpu_config.py` and read environment variables instead of any hardcoded host:

- **Local CUDA GPU** (recommended when running on a Linux/Windows GPU workstation;
  auto-detected if `nvidia-smi` succeeds and `TRACE_SSH_HOST` is unset):
  - `TRACE_EXEC_MODE=local`
  - `TRACE_BASE_MODEL=Qwen/Qwen2.5-Coder-7B-Instruct` (or a local snapshot directory)
  - The shipped `results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz` unpacks automatically into
    `adapters/` on first local run (or pass `--adapter <path>`).
- **Remote SSH GPU Host**:
  - `TRACE_EXEC_MODE=ssh`
  - `TRACE_SSH_HOST=<user>@<host>`
  - `TRACE_SSH_PORT=22`
  - `TRACE_REMOTE_DIR=/path/to/workdir`
  - `TRACE_REMOTE_PY=python3`
  - `TRACE_BASE_MODEL=Qwen/Qwen2.5-Coder-7B-Instruct`
- **CPU-Only / Offline Mode**: run `product_server.py --no-model` or `run_pipeline.py --no-model`
  to inspect Slither alerts, all 9 deterministic evidence cards, SWC definitions, and precedence drawers
  with zero GPU dependency.
