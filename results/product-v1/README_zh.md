# Product v1 · 上传合约文件，获取三列安全审查报告

> **语言：** [English](README.md) | 中文

> 说明：JSON 接口契约与可复现汇总指标请见 [`schema_zh.md`](schema_zh.md)、[`eval-panel.json`](eval-panel.json) 与 [`bootstrap-ci-summary.json`](bootstrap-ci-summary.json)。

除模型推理外，其余分析流程全部在本地运行（通过 `gpu_config.py` 自动选择：有可用本地 CUDA GPU 时默认本地运行，也支持远端 SSH GPU 或 `--no-model` 无 GPU 离线模式）。

## 启动方式

```bash
python -B product_server.py --port 7630
# 启动后访问 http://127.0.0.1:7630/（或 http://127.0.0.1:7630/eval 查看评测面板）
```

页面内置 `/api/examples` 提供的 4 个一键示例合约（`reentrancy_insecure.sol`、`CompletionRate.sol`、`blackjack.sol`、`insecure_transfer.sol`）、顶部 JSON / HTML 报告导出按钮、可折叠证据抽屉（SWC 官方定义与来自 `gold-v2.jsonl` 的最近邻先例）、面板内“生成候选补丁 (7B)”按钮（`POST /api/patch`，生成自包含补丁并依次校验 `solc` 编译 / Slither 原告警消除 / ABI 一致性，展示 Unified Diff 并支持下载 `.sol`），以及按需“运行纯 7B CoT 扫描”抽屉（`POST /api/discover`，`single_stage`）。

命令行无界面批量模式：

```bash
python -B run_pipeline.py path/to/file.sol --out results/product-v1/out
```

## 单次运行流程

1. 本地 Slither 0.11.6 扫描源码；`triage_scan.py` 按 `pragma` 从本机或缓存的 `solc` 版本自动匹配编译器。
2. 将检测器映射到六大基准漏洞类别；每条告警生成一个附带 ±8 行上下文切片与所属函数签名的候选条目。
3. 候选条目经已配置的 CUDA GPU（通过 `gpu_config.py` 自动选本地或 SSH 远端 GPU）由 `triage-lora-v5`（Qwen2.5-Coder-7B + LoRA r32）叠加后置约束修复输出 JSONL 判定；当前生效适配器由 `gpu_config.py` 中的 `TRACE_ADAPTER` 统一配置（默认 `triage-lora-v5/epoch-1`，权重归档于 GitHub Release `v1.0`）。
4. `triage_advice.py` 将检测器、类别与判定组合为 `worth_fixing` / `needs_context` / `suspect_false_positive` 三档建议与三步修复指南。
5. `triage_flow.py` 通读整份源码（而非仅读局部切片），按检测器抽取九种确定性源码证据卡：`recipient_provenance`、`reentrancy_order`、`return_check`、`timestamp_use`、`loop_call`、`token_return_flow`（沿 `import` 解析目标代币实现）、`division_precision`、`origin_check` 与 `arithmetic_safety`。仅当确定性事实明确反驳工具告警（`contradicts`，如存在 `nonReentrant` 互斥锁、构造器写死收款人、返回值已检查、目标代币失败必 `revert`、SafeMath / Solidity 0.8 检查算术）时，才将 `confirmed` 自动降级为 `insufficient`；`supports` 与 `unsettled` 保留原判并展示行号证据。
6. 融合 JSON 供 `product.html` 渲染与 `/api/report/<job>.json` 返回；`/api/report/<job>.html` 通过 `report_html.py` 导出完全自包含的离线 HTML 报告。

## 界面语言（中文 / English）

Web 审查台原生内置中英双语界面。点击右上角齿轮图标打开 Settings，选择 `English` / `中文` 即可实时切换全部界面文案（标题、状态栏、统计卡片、筛选标签、判定徽章、证据摘要、修复建议三步及已知边界提示），选择保存在 `localStorage["trace.lang"]`。首次访问默认按浏览器语言 `navigator.language` 自动匹配。

## 多版本 Solidity 实测参考

| 示例合约 | `solc` | 工具告警 | 分诊结果 | 端到端耗时 |
|---|---:|---:|---|---|
| `demo/examples/CompletionRate.sol` | 0.8.20 | 1 | 1 `likely` | 20.9 s |
| `reentrancy/0x01f8c4e3...9d3f.sol` | 0.4.26 | 1 | 1 `confirmed` | 20.8 s |
| `demo/examples/reentrancy_insecure.sol` | 0.5.17 | 1 | 1 `confirmed` | 22.3 s |
| `demo/examples/blackjack.sol` | 0.4.9 | 6 | 6 `confirmed` | 21.2 s |

## 已知系统边界

- 单文件上传限制：不支持外部 `import`、不超过 `64 KB` 且不超过 `1,200` 行（含 `import` 的工程请使用下文 `.zip` 工程上传模式）。
- 算术漏洞覆盖补齐：Slither 原生无整数溢出检测器（A7 集 `0/116`）；Trace 通过 `recall_patterns.py` 的四类本地静态算术检查与第 9 张 `arithmetic_safety` 证据卡（`triage_flow.py`）在 A7 命中 **115/116（99.14%）**、SmartBugs `arithmetic` 命中 **15/15（100%）**，并在 OpenZeppelin/Solmate 150 份现代 0.8 合约上保持 **94.0%（141/150）零告警**（见 [arith-coverage-scores.json](arith-coverage-scores.json)）。
- 分诊模型生成的文字原因（`reason`）仍倾向模板化复述，因此界面将结构化三步修法（`advice.how`）与确定性源码行级证据卡放在主位，将模型原话置于引用区。
- 独立发现（工具漏报补充栏）当前能力仍有明确边界：Code4rena 52 窗盲测上，`detect-v7` 3 种子均值为 `6.0/32`（范围 `3–9/32`、误报 `0–6/20`、全 3 种子 `0/52` JSON 塌陷，见 [detect-v7-seeds.json](detect-v7-seeds.json)）；零样本结构化上下文四步机理 CoT（`POST /api/discover` 默认 `single_stage`）达到 `14/32`（`7/32` 机理精确对齐、`0/20` 误报），前端仍明确标注为 `experimental`，完整十组对比与 18 条漏报归因见 [c4-mvp-scores.json](c4-mvp-scores.json) 与 [c4-missed-18-analysis.json](c4-missed-18-analysis.json)。

## GPU 不可达时的离线降级

- `gpu_config.gpu_reachable()` 在 `local` 模式检查本机 CUDA，或在 `ssh` 模式对 `$TRACE_SSH_HOST:$TRACE_SSH_PORT` 做 4 秒 TCP 探测；不可达时秒级返回（整轮约 `5.5 s`）而非卡死在 SSH 超时。
- 报告仍完整渲染：告警保持 `verdict = "unparsed"` 并计入 `counts.unjudged`，页面与导出 HTML 顶部均显示显著离线提示横幅（标明仅为 Slither 与确定性规则结果），且将修复栏改标为 `unreviewed`，附带三步人工核对步骤。

## 独立发现面板（`experimental`）

- 自动审查时的 `model.discoveries` 由 `recall_patterns.py` + `triage-lora-v5` 产出；页面另提供按需纯 7B 零样本 CoT 扫描（`POST /api/discover` via `discover_cot.py`，锁定已验证最优的单阶段 `single_stage` / `base_ctx_cot`；两阶段 Critic 因过度驳回 25/25 候选默认关闭）。
- 历史微调检测适配器 `detect-v7` 在 `a4-v1` 验证集 3 种子均值 `0.9872 ± 0.0029`、冻结测试 `0.9738 ± 0.0073`（精确率 `0.9842 ± 0.0059`），Code4rena 盲测均值 `6.0/32` 且 JSON 塌陷从 `v6` 的 `49/52` 降为 `0/52`。

## 评测面板（在线路由 + 离线快照）

- `product_server.py` 在 `GET /eval` 实时展示评测面板，同一份自包含离线快照 [`eval-report.html`](eval-report.html) 亦可直接由本地磁盘打开，控制台零报错。
- 可通过 `python -B build_eval_panel.py` 重新生成 [`eval-panel.json`](eval-panel.json) 与 HTML 快照（仅读取已存储 JSON，无需 GPU）。
- 面板涵盖 **16 个数据分区（96 行实测指标）**，覆盖 `gold-v2`、`modern 0.8`、`triage-lora-v5` 3 种子方差与 §4.3 5 轴消融、`Safe-100`（`61.90%` 抑制）、`neg-381`、50 样本 $\kappa$ 审查、`detect-v7` 3 种子、Code4rena 10 组范式对照、RQ3 30 目标修复与 `py-evm` 验证，以及 Bootstrap 95% CI 与 0% SWC 编造审计（`bootstrap-ci-summary.json`）。

## 整工程 `.zip` 上传模式

支持上传整个 `.zip` 工程归档或在 CLI 传入工程目录：

```bash
python -B run_pipeline.py path/to/project --project --name MyProject --out results/product-v1/out
```

执行顺序：（1）`project_intake.py` 扫描目录/压缩包，解析 `pragma` 与 `import` 重映射；（2）最多选取 `--max-targets`（默认 12）个可编译合约（自动跳过 `node_modules`、`test`、`script`、`build` 与依赖库目录）；（3）对每个编译通过的目标运行 Slither 生成候选；（4）对工程内所有 `.sol`（含未能编译文件）运行 `recall_patterns.py` 静态模式召回；（5）按文件相对路径写入 `source_file` 并汇总到 `merged.by_file`。

退出码：`0` 全部成功、`2` 无可扫文件、`3` 已写出报告但存在未编译文件（按文件给出可读错误原因，无 Traceback）。安全限额：`20 MB` zip、解压后 `80 MB`、4,000 条目、400 个 `.sol`、单文件 `1 MB`，严格拦截路径穿越（zip-slip）与符号链接。

## 在自有 GPU 上运行（本地 CUDA / 远端 SSH / 离线 CPU）

所有模型入口共享 `gpu_config.py`，通过环境变量切换而无需改源码：
- **本地 CUDA GPU**（检测到 `nvidia-smi` 且未设置 `TRACE_SSH_HOST` 时自动启用）：`TRACE_EXEC_MODE=local`，底座默认 `Qwen/Qwen2.5-Coder-7B-Instruct`（可用 `TRACE_BASE_MODEL` 指定本地目录），首次运行自动解压 `results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz` 到 `adapters/`。
- **远端 SSH GPU**：设置 `TRACE_EXEC_MODE=ssh`、`TRACE_SSH_HOST=<user>@<host>`、`TRACE_SSH_PORT=22`、`TRACE_REMOTE_DIR=/path/to/workdir`、`TRACE_REMOTE_PY=python3`。
- **纯 CPU 离线模式**：传入 `--no-model` 即可零 GPU 运行 Slither 扫描、九种确定性证据卡、SWC 定义与先例抽屉。
