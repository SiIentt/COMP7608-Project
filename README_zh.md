# COMP7608 · Trace 智能合约安全审查系统

> **语言：** [English](README.md) | 中文

**Trace** 是一套面向以太坊 Solidity 智能合约的混合式大语言模型安全检测、告警分诊与自动修复系统：以本地 **Slither + 14 类静态召回模式（17 条规则分支，含 4 类算术补齐）** 为高召回基座，叠加 **4-bit QLoRA 微调 7B 分诊模型（`triage-lora-v5/epoch-1`）** 与 **九种整文件/跨文件确定性源码证据卡（只降不升安全门控）**，并提供基于单文件自包含约束的 **7B 自动修复闭环（`/api/patch`）** 与 **零样本四步机理 CoT 独立发现接口（`/api/discover`）**。

## 核心指标速览（Results at a Glance）

| 研究线 / 维度 | 评测基准与规模 | 核心结果（点估计 / 95% Bootstrap CI） | 数据来源 |
|---|---|---|---|
| **RQ2 主分诊准确率** | 修订金标 `gold-v2`（$n=60$） | R0 规则 `0.6333` → v5 单干 `0.7500` → **混合 `0.9167`**（3-seed `0.8945 ± 0.0208`） | [scores-v5-seeds.json](results/triage-v1/scores-v5-seeds.json) |
| **RQ2 域外 0.8 稳定性** | 全假告警留出抑制 `batch3`（$n=29$） | v5 单干 `0.4943 ± 0.2113` → **+九种证据卡 `0.8736 ± 0.0163`** `[0.7471, 0.9770]` | [scores-v5-seeds.json](results/triage-v1/scores-v5-seeds.json) |
| **RQ2 Safe-100 误报抑制** | OZ v5/Solmate/Solady（100 份 / 42 告警） | 模型压降 `52.38%` → **混合 `61.90%`** `[0.4762, 0.7619]`；真告警保留 **`97.37%`** `[0.9211, 1.0000]` | [safe-100-scores.json](results/product-v1/safe-100-scores.json) |
| **RQ1 算术补齐与盲测** | A7（116 处）/ OZ-150 / Code4rena（52 窗） | Slither `0/116` → **Trace `115/116` (99.14%)**、现代库 `94%` 零误报；C4 `base_ctx_cot` **`14/32` (`F1=0.6087 [0.4390, 0.7692]`, `0/20` FP)**；`detect-v7` 3-seed 测试 `0.9738 ± 0.0073`、C4 `0.1875 ± 0.0765`（全 `0/52` JSON 塌陷） | [arith-coverage-scores.json](results/product-v1/arith-coverage-scores.json) · [c4-mvp-scores.json](results/product-v1/c4-mvp-scores.json) · [18 漏报归因](results/product-v1/c4-missed-18-analysis.json) · [detect-v7-seeds.json](results/product-v1/detect-v7-seeds.json) |
| **RQ3 自动修复与 EVM** | 30 目标（15 夹具 + 15 真实） | `trace_sc_retry1` 编译 **`26/30 (0.8667 [0.7333, 0.9667])`**、EVM **`11/15 (0.7333 [0.5317, 0.9333])`**、真修 **`15/30 (0.5000 [0.3000, 0.6667])`** | [repair-rq3-scores.json](results/product-v1/repair-rq3-scores.json) |
| **Proposal §4.2 SWC 审计** | 全库 206 份 `.jsonl` + `triage_evidence` | 模型自生成 SWC ID **`0` 条**，静态绑定 **`13/13 = 100%`** 合法，**编造 SWC ID 率 `0.0%`** | [bootstrap-ci-summary.json](results/product-v1/bootstrap-ci-summary.json) |

## 快速导航

| 用途 | 入口文件 |
|---|---|
| **在本地 GPU 上部署运行** | [**部署与运行指南（SETUP_GUIDE_zh.md）**](SETUP_GUIDE_zh.md) · [English Setup Guide](SETUP_GUIDE.md) · [Python 依赖清单](requirements.txt) · [GPU 便携配置](gpu_config.py) |
| **启动在线审查网页与离线评测面板** | [产品服务 (`product_server.py`)](product_server.py) · [16 分区 96 行离线评测面板](results/product-v1/eval-report.html) · [产品说明与边界](results/product-v1/README_zh.md) · [JSON 接口契约](results/product-v1/schema_zh.md) |
| **评测指标汇总** | [评测面板数据 (`eval-panel.json`)](results/product-v1/eval-panel.json) · [置信区间与 SWC 审计 (`bootstrap-ci-summary.json`)](results/product-v1/bootstrap-ci-summary.json) · [消融实验数据 (`scores-v5-ablations.json`)](results/triage-v1/scores-v5-ablations.json) · [P5 交叉矩阵 (`matrix-summary.json`)](results/triage-v1/matrix-summary.json) · [P5 单轴消融 (`ablation-summary.json`)](results/triage-v1/ablation-summary.json) |
| **自动化单元测试与验证** | [零 GPU 行为回归测试 (`tests/test_trace_core.py`)](tests/test_trace_core.py) · [15 对夹具 EVM 攻击回归 (`repair_evm_tests.py`)](repair_evm_tests.py) · [评测面板生成器 (`build_eval_panel.py`)](build_eval_panel.py) · [置信区间与 SWC 审计 (`scripts/compute_bootstrap_ci.py`)](scripts/compute_bootstrap_ci.py) |
| **基准与离线对比脚本** | [Proposal](Proposal-3036842674+3036842791+3036840951+3036842179+3036842583+3036841539.pdf) · [A4 冻结基准说明 (`DATA_CARD_zh.md`)](data/frozen/a4-v1/DATA_CARD_zh.md) · [训练与修复脚本 (`scripts/`)](scripts/) |
| **示例合约与离线导出快照** | [4 个内置一键示例 (`demo/examples/`)](demo/README_zh.md) · [重入报告快照](results/product-v1/demo-backup/reentrancy_insecure-report.html) · [算术报告快照](results/product-v1/demo-backup/insecure_transfer-report.html) |

## 一键启动（本地 CUDA GPU 或无 GPU 离线模式）

> **运行环境提示：** 以下命令均请在与 [`requirements.txt`](requirements.txt) 匹配的 Python 3.10 虚拟环境（`venv` / `conda`）内执行（详细 CUDA PyTorch 或无 GPU 最小依赖安装步骤见 [SETUP_GUIDE_zh.md](SETUP_GUIDE_zh.md)）。若直接在未安装依赖的系统 Python 中运行，将报 `ModuleNotFoundError`（如缺少 `eth_tester`）。

```bash
# 0) 克隆仓库，激活已安装 requirements.txt 的 Python 3.10 虚拟环境并自检（若从 GitHub 拉取，可自 Release 下载权重放入 results/adapters-backup/）
git clone https://github.com/SiIentt/COMP7608-Project.git
cd COMP7608-Project
# python -m venv .venv && source .venv/bin/activate   # Windows PowerShell: .\.venv\Scripts\Activate.ps1
# pip install -r requirements.txt                    # CUDA PyTorch 或纯 CPU 最小安装见 SETUP_GUIDE_zh.md
python -B gpu_config.py --check

# 1) 启动 Web 审查界面（本地有 NVIDIA CUDA GPU 时自动走 local 模式；http://127.0.0.1:7630/）
TRACE_EXEC_MODE=local python -B product_server.py --port 7630

# 2) 纯 CPU / 无 GPU 快速体验模式（运行 Slither + 九种确定性证据卡；启动后访问 http://127.0.0.1:7630/ 可一键体验 4 个内置示例）
python -B product_server.py --port 7630 --no-model

# 3) 运行零 GPU 行为回归测试与 EVM 攻击测试
python -B -m unittest discover -s tests -v
python -B repair_evm_tests.py
```

- **模型权重与跨平台切换**：[gpu_config.py](gpu_config.py) 支持**本地 CUDA GPU**（首次运行自动解压 `results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz`；若从 GitHub 克隆，请自 [Release `v1.0`](https://github.com/SiIentt/COMP7608-Project/releases/tag/v1.0) 直接下载 [`triage-lora-v5-2026-11-29.tar.gz`](https://github.com/SiIentt/COMP7608-Project/releases/download/v1.0/triage-lora-v5-2026-11-29.tar.gz) 放入 `results/adapters-backup/`）与**任意远端 SSH GPU** 无代码修改切换；底座默认加载 `Qwen/Qwen2.5-Coder-7B-Instruct`（可用 `TRACE_BASE_MODEL` 指定本地缓存目录）。详细 Linux/Windows 部署步骤请见 [SETUP_GUIDE_zh.md](SETUP_GUIDE_zh.md)。
- **目录说明**：核心主链路与评测入口位于根目录；微调与 RQ3 基准构建脚本归档于 `scripts/`；单元测试与攻防验证夹具位于 `tests/` 与 `results/product-v1/fixtures-repair/`；离线 HTML 快照（`eval-report.html`、`demo-backup/*.html`）与核心汇总 JSON 指标保存在 `results/` 下。
