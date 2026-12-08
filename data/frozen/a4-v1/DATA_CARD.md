# A4 Primary Benchmark `a4-v1`

> **Language:** English | [中文](DATA_CARD_zh.md)

Constructed from 1,948 supervised candidate windows in A3 `7b-v2`. Frozen splits are integrity-tracked via SHA-256; any revision creates a new versioned directory.

| Split | Assigned Groups | Groups w/ Kept Windows | Windows Before Filter | Kept Windows | Labelled Positives | Unrecorded / Empty |
|---|---:|---:|---:|---:|---:|---:|
| train | 129 | 129 | 1,374 | 1,203 | 1,001 | 202 |
| validation | 18 | 18 | 201 | 192 | 153 | 39 |
| test | 37 | 37 | 373 | 373 | 280 | 93 |

Targeting a 70/10/20 contract-group split, contracts are first clustered by near-identical source, identical source hashes, and upstream-verified mainnet addresses (184 groups form 149 clusters; 8 source records carry identifiable mainnet addresses, while the rest use benchmark group IDs and source checks). Using fixed seed `7608`, cluster assignment balances source family, vulnerability category, and positive/negative window counts.

Across full contracts, window bodies, and body-plus-reference contexts, consecutive Solidity-token 8-gram sets are extracted after normalizing identifiers in order of appearance, flagging near-duplicates at Jaccard $\ge 0.80$ (full-sequence comparison when fewer than 8 tokens). Cross-split conflicts prioritize test first, validation second, and train last: removing 180 windows eliminates all 1,140 cross-split collisions (0 remaining; dropped windows and surviving counterparts are logged in `excluded.csv`). Within-split overlap is permitted, and evaluation aggregates predictions per contract and original source location. Note that an 8-gram threshold cannot catch short code reuse or template-level similarity.

`audit.json` records per-category denominators and cross-template statistics. Positive labels come from upstream ground truth; empty answers only mean no defect was recorded. During validation/test inference, only the `system` and `user` entries of `messages` are fed to the model, while `assistant`, `findings`, and template metadata serve scoring only. Results are reported separately for SmartBugs and SolidiFI.

This frozen split covers SmartBugs Curated and SolidiFI. False-positive suppression on audited safe libraries (Safe-100) is evaluated separately, and an on-chain deployment-timestamped temporal holdout remains future work. Evaluation relies on on-chain deployment timestamps rather than file modification dates, and distinguishes unrecorded benchmark windows from audited safe contracts.
