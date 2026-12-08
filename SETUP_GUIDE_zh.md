# Trace 智能合约审查系统 · 部署与运行指南（本地 GPU 部署）

> **语言：** [English](SETUP_GUIDE.md) | 中文

本指南面向在**自有 NVIDIA GPU 机器**（Linux 工作站 / GPU 服务器 / Windows 主机）上完整运行 **Trace** 的评审老师与接手开发者。系统已通过 [gpu_config.py](gpu_config.py) 移除所有个人主机地址硬编码，**无需修改任何源码**即可自动切换至本地 CUDA GPU（亦可选配任意远端 SSH GPU 或无 GPU 离线模式）。

---

## 0. 零配置离线快速查看（无需安装任何环境）

如果您只想先快速核查实验数据与页面导出效果，可直接用浏览器打开以下**完全自包含的离线 HTML 文件**：

- **全量评测面板（16 个数据分区 / 96 行实测表）**：[results/product-v1/eval-report.html](results/product-v1/eval-report.html)
- **实时模型审查导出示例（重入漏洞，`reentrancy_insecure.sol`）**：[results/product-v1/demo-backup/reentrancy_insecure-report.html](results/product-v1/demo-backup/reentrancy_insecure-report.html)
- **离线算术安全证据卡示例（算术溢出，`insecure_transfer.sol`）**：[results/product-v1/demo-backup/insecure_transfer-report.html](results/product-v1/demo-backup/insecure_transfer-report.html)

---

## 1. 硬件与系统要求

| 组件 | 推荐配置 | 最低说明 |
|---|---|---|
| **GPU（仅跑 7B 模型时需要）** | NVIDIA CUDA GPU ≥ **12 GB** 显存（RTX 3060 12G / 3090 / 4090 / A100 / L40，Ampere 及以上架构原生支持 `bfloat16`） | 4-bit NF4 加载 `Qwen2.5-Coder-7B-Instruct` 权重占约 **5.2 GB**，推理峰值约 **8–12 GB**；8 GB 显卡请将推理 `--batch` 调为 `1`；无 GPU 可走 `--no-model` |
| **Python** | **Python 3.10**（已测 `3.10.2` / `3.10.12`） | 需 `pip` 与 `venv`/`conda` |
| **磁盘空间** | ≥ **20 GB** 可用空间 | 底座模型约 `14.2 GB`（HuggingFace/ModelScope 缓存）+ 适配器 `285 MB` + `solc` 缓存 |
| **操作系统** | **Linux（Ubuntu 22.04 已测）** 或 **Windows 10/11** | [triage_scan.py](triage_scan.py) 已兼容双平台路径解析 |

---

## 2. 在本地 GPU 机器上从零部署（5 步启动）

> 以下所有命令均在项目根目录（先 `git clone https://github.com/SiIentt/COMP7608-Project.git` 并 `cd COMP7608-Project`，或解压压缩包进入含 `product_server.py` 的目录）下执行。

### Step 1 — 创建 Python 3.10 环境并安装依赖

**Linux（Ubuntu 推荐 conda 或 venv）：**

```bash
conda create -n trace python=3.10 -y
conda activate trace
pip install torch --index-url https://download.pytorch.org/whl/cu124
pip install -r requirements.txt
```

**Windows（PowerShell）：**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install torch --index-url https://download.pytorch.org/whl/cu124
pip install -r requirements.txt
```

> 注：如果只需运行前端静态分析 + 九种确定性证据卡（`--no-model`），可跳过 `torch` / `bitsandbytes` 等大模型库，只装 `slither-analyzer==0.11.6`、`solc-select` 与 `eth-tester`、`py-evm`、`web3`。

---

### Step 2 — 准备 Solidity 编译器（`solc`）

[triage_scan.py](triage_scan.py) 会自动根据合约的 `pragma solidity` 匹配并切换对应版本的 `solc`：

- **Linux 环境（推荐）**：请用 `solc-select` 安装常用编译器版本（系统会自动检索 `~/.solc-select/artifacts/solc-*/solc-*` 与 `PATH` 中的 `solc`）：

```bash
solc-select install 0.4.9 0.4.24 0.4.25 0.4.26 0.5.17 0.8.0 0.8.10 0.8.20
```

- **Windows 环境（若包含本地包）**：本机压缩包在 `results/a6/compilers/` 缓存了 `0.4.9 – 0.8.39` 共 45 个版本的 `solc.exe`（若通过 `git clone` 获取且未含该目录，同样可用 `pip install solc-select` 或把 `solc` 加入 `PATH`）；如果目录路径包含中文，`triage_scan.py` 会自动镜像到临时 ASCII 目录以防 `crytic-compile` 报错。

---

### Step 3 — 底座模型与微调适配器准备

1. **微调分诊适配器（`triage-lora-v5/epoch-1`）**
   - 若从课程提交包获取，`results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz`（约 285 MB）已随包附带；**若通过 `git clone` 从 GitHub 获取**，请从 [Release `v1.0`](https://github.com/SiIentt/COMP7608-Project/releases/tag/v1.0) 一行下载 [`triage-lora-v5-2026-11-29.tar.gz`](https://github.com/SiIentt/COMP7608-Project/releases/download/v1.0/triage-lora-v5-2026-11-29.tar.gz) 并解压：

```bash
mkdir -p results/adapters-backup adapters
curl -L -o results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz https://github.com/SiIentt/COMP7608-Project/releases/download/v1.0/triage-lora-v5-2026-11-29.tar.gz
tar -xzf results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz -C adapters
```

   - **首次在本地 GPU 运行时，`gpu_config.py` 也会自动将 `results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz` 解压到 `adapters/triage-lora-v5/epoch-1`**。

2. **底座模型（`Qwen/Qwen2.5-Coder-7B-Instruct`）**
   - 默认无需配置：首次触发模型推理时，`transformers` 会自动从 HuggingFace 下载 `Qwen/Qwen2.5-Coder-7B-Instruct`（约 14.2 GB）。
   - **内网/镜像/已有本地权重**：
     - 若需走镜像下载（如国内网络）：`export HF_ENDPOINT=https://hf-mirror.com`
     - 若服务器本地已存有权重目录（完全离线加载）：设置 `TRACE_BASE_MODEL` 指向该目录路径，例如：

```bash
export TRACE_BASE_MODEL=/path/to/Qwen2.5-Coder-7B-Instruct
```

---

### Step 4 — 一行环境自检（运行前确认）

运行下面命令可在 2 秒内确认 Python 包、CUDA 显卡、`slither`、4 个内置示例所需的 `solc` 版本以及 `triage-lora-v5` 权重包均已就绪（零显存占用）：

```bash
python -B gpu_config.py --check
```

预期输出关键项均为 `[OK]`（可加 `--json` 输出机器可读格式）；如有缺项，命令会直接打印对应的一行修复命令。

---

### Step 5 — 启动 Web 审查服务并体验功能

**Linux：**

```bash
export TRACE_EXEC_MODE=local
python -B product_server.py --port 7630
```

**Windows PowerShell：**

```powershell
$env:TRACE_EXEC_MODE = "local"
python -B product_server.py --port 7630
```

> **提示（无桌面环境的远端 Linux GPU 服务器或容器）**：服务默认监听 `127.0.0.1:7630`（若需容器/局域网暴露，可额外传入 `--host 0.0.0.0`）。在您自己电脑上通过 SSH 端口转发即可在本地浏览器直接打开交互界面：
> ```bash
> ssh -N -L 7630:127.0.0.1:7630 <user>@<your-gpu-server>
> ```
> 随后在本地浏览器访问 `http://127.0.0.1:7630/`（审查主页）与 `http://127.0.0.1:7630/eval`（16 分区 96 行评测面板）。

**界面核心交互功能验证路径：**
1. 点击顶部 **4 个一键示例**：
   - `reentrancy_insecure.sol`（`0.5.17 · 重入漏洞`）
   - `CompletionRate.sol`（`0.8.20 · 先除后乘`）
   - `blackjack.sol`（`0.4.9 · 多告警 6 条`）
   - `insecure_transfer.sol`（`0.4.10 · 算术溢出`，展示第 9 张 `arithmetic_safety` 证据卡）
2. 上传任意单文件 `.sol` 或多文件 `.zip` 工程，查看三档分诊栏、9 种确定性源码证据卡（高亮精确源码行号）、修复建议与可折叠 **SWC / `gold-v2` 先例** 抽屉；顶部可一键导出 `.json` 或独立 `.html`。
3. 在告警详情区点击 **`Generate candidate patch (7B)`**（调用 `POST /api/patch`），自动生成单文件自包含补丁并运行 `solc` 编译、Slither 消警与公开 ABI 一致性三重校验。
4. 在底部实验栏点击 **`Run pure 7B CoT scan`**（调用 `POST /api/discover`，`single_stage` 模式），对合约函数运行零样本四步机理审计扫描。

---

## 3. 命令行验收与可复现命令

```bash
# 1) 单文件 CLI（本地 GPU 完整审查 + 分诊 + 9 证据卡）
TRACE_EXEC_MODE=local python -B run_pipeline.py demo/examples/reentrancy_insecure.sol --out results/product-v1/out

# 2) 单文件 CLI（纯 CPU / 不调大模型，仅跑 Slither + 确定性规则 + 证据卡）
python -B run_pipeline.py demo/examples/CompletionRate.sol --out results/product-v1/out --no-model

# 3) 多文件工程目录模式（自动解析 vendored 依赖与跨文件继承守卫）
TRACE_EXEC_MODE=local python -B run_pipeline.py <project-dir> --project --name MyProject --out results/product-v1/out

# 4) 纯 7B CoT 提示词构造零 GPU 干跑自检
python -B discover_cot.py --dry-run demo/examples/reentrancy_insecure.sol

# 5) RQ3 15 对夹具进程内 py-evm 攻击回归测试（零 GPU，验证 vuln 0/15 vs patched 15/15）
python -B repair_evm_tests.py

# 6) 核心行为回归单元测试（零 GPU，覆盖全部 9 种证据卡、算术召回与便携配置）
python -B -m unittest discover -s tests -v

# 7) 离线重新汇总全部 JSON 评测成绩为 eval-panel.json 与 eval-report.html（零 GPU）
python -B build_eval_panel.py
```

---

## 4. 环境变量速查表（支持随时切换模式）

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `TRACE_EXEC_MODE` | 自动检测（有本地 CUDA 且未设 `TRACE_SSH_HOST` 时为 `local`） | 设为 `local` 强制本机 CUDA；设为 `ssh` 强制走远端 SSH |
| `TRACE_BASE_MODEL` | 自动（优先 legacy 本地路径，否则 `Qwen/Qwen2.5-Coder-7B-Instruct`） | 设为本地 HuggingFace 权重快照目录可完全离线运行 |
| `TRACE_ADAPTER` | `triage-lora-v5/epoch-1` | 分诊 LoRA 适配器路径（本地模式自动从备份 `.tar.gz` 解压） |
| `TRACE_DISCOVER_MODE` | `single_stage` | `POST /api/discover` 模式（已锁定实证最优单阶段四步机理 CoT） |
| `REVIEW_SLITHER` | 自动探测环境中的 `slither` | 当虚拟环境未激活时，可手动指定 `slither` 可执行文件绝对路径 |
| `REVIEW_SOLC_CACHE` | Windows 默认临时目录 / 本机缓存 | 中文路径下自动镜像 `solc` 的 ASCII 缓存目录 |
| `TRACE_SSH_HOST` | 空（不连接任何个人主机） | 仅在选用**远端 SSH GPU**时设为 `<user>@<gpu-host>` |
| `TRACE_SSH_PORT` | `22` | 远端 SSH 端口 |
| `TRACE_REMOTE_DIR` | `/root/comp7608-a4-v1` | 远端工作目录 |
| `TRACE_REMOTE_PY` | `python3` | 远端 Python 解释器路径 |

---

## 5. 常见问题排查（Troubleshooting）

1. **Slither / `solc` 报错 `"no local compiler builds this file"`**
   - 确认已按 Step 2 安装对应 `pragma` 的 `solc` 版本（Linux 跑 `solc-select install <ver>`），或执行 Step 4 自检确认 `solc_versions > 0`。
2. **首次加载模型缓慢或网络无法直连 HuggingFace**
   - 设置镜像 `HF_ENDPOINT=https://hf-mirror.com`，或事先下载好模型目录后设置 `TRACE_BASE_MODEL=/path/to/Qwen2.5-Coder-7B-Instruct`。
3. **显存不足（CUDA Out of Memory，如 8 GB 显卡）**
   - 使用 CLI 时加 `--batch 1`（`run_pipeline.py ... --batch 1`）；如仅为验证工具层与确定性证据卡，可直接启动 `python -B product_server.py --no-model`。
4. **旧架构显卡（如 V100 / T4 / RTX 20 系，Compute Capability < 8.0）提示不支持 `bfloat16`**
   - 三个推理脚本默认采用 `torch.bfloat16` 计算精度（RTX 30/40/A100/L40 原生支持）。如在 T4/V100 上运行，仅需将 `triage_runner.py`、`repair_runner.py`、`discover_cot_runner.py` 中的 `torch.bfloat16` 改为 `torch.float16` 即可。
5. **需要纯 CPU 环境运行（无 NVIDIA 显卡）**
   - 运行 `python -B product_server.py --port 7630 --no-model` 或直接打开离线报告 [eval-report.html](results/product-v1/eval-report.html)。

---

## 6. 核心文件结构速览

- **核心运行与评测源码（根目录）**：`product_server.py`、`run_pipeline.py`、`gpu_config.py`、`triage_scan.py`、`triage_candidates.py`、`triage_checks.py`、`triage_flow.py`、`triage_advice.py`、`triage_evidence.py`、`recall_patterns.py`、`project_intake.py`、`source_index.py`、`report_html.py`、`repair_patch.py`、`repair_evm_tests.py`、`discover_cot.py`、`triage_runner.py`、`repair_runner.py`、`discover_cot_runner.py`、`build_eval_panel.py`
- **离线基准构建参考脚本**（仅在需要从 `data/raw/` 原始语料重切基准时使用）：`make_windows_7b.py`、`freeze_a4.py`、`eval_a5.py`、`run_a6.py`、`score_a6.py`、`score_a7.py`
- **训练/修复辅助与自动化测试**：`scripts/`（独立生产分诊训练 `train_triage.py`、RQ3 修复基准构建与评测 `build_repair_bench.py`、`score_repair_rq3.py`、样本级 Bootstrap CI 与 SWC 审计 `compute_bootstrap_ci.py`）、`tests/test_trace_core.py`（自带 `tests/fixtures/`，克隆即跑）
- **文档与配置**：`README.md` / `README_zh.md`、`SETUP_GUIDE.md` / `SETUP_GUIDE_zh.md`、`requirements.txt`、`.gitignore`
- **模型适配器备份（GitHub Release）**：`results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz`（生产分诊权重；`detect-v7-lite-2026-12-04.tar.gz` 研究对照）
- **前端、评测面板、文档与夹具**：`results/product-v1/`（含 `product.html`、`eval.html`、`eval-report.html`、`eval-panel.json`、`demo-backup/`、`fixtures-repair/`、汇总指标 `*.json` 与双语 `*.md`）、`results/triage-v1/`（先例库与评分 JSON）及 `results/a6/detector-mapping.json`
- **内置示例与基准数据**：`demo/examples/`（全部 4 个内置一键示例）、`data/frozen/a4-v1/`（A4 基准复验）
