# Trace 审查报告 JSON 接口契约

> **语言：** [English](schema.md) | 中文

一个上传动作的产物。由 `run_pipeline.py <file.sol>` 生成，`report-<stem>.json`。
上游：本地 Slither（`triage_scan.py`）+ 分诊模型（`triage_runner.py`，默认适配器 `triage-lora-v5/epoch-1`，可通过 `gpu_config.py` 中的 `TRACE_ADAPTER` 配置）。

## 1. 顶层

| 键 | 含义 |
|---|---|
| `contract` | 文件信息：`file`、`sha256`、`lines`、`pragma`、`solc`、`generated_at`、`elapsed_seconds` |
| `tools.slither` | `status`（ok/empty）、`version`、`raw_detectors`、`alerts`、`skipped` |
| `model` | `triage_adapter`、`triage_status`（ok / unavailable / skipped）、`triage_note`、`discoveries_adapter`、`discoveries_status`（ok / empty / unavailable / skipped）、`discoveries_note`、`discoveries_suppressed`（落在 Slither 已告警行 ±3 内、因而不单独判定的召回候选数）、`discoveries` |
| `findings` | 一条工具告警一个对象，见 §2 |
| `merged` | `worth_fixing` / `needs_context` / `suspect_false_positive` / `tool_missed` / `overridden_by_checks` + `counts`（含 `unjudged`：模型没给结论的告警数） |
| `coverage` | `tool_categories`、`categories_with_no_tool_alert`、`note` |
| `files` | 中间产物路径（candidates / triage run），便于复核 |

## 2. findings[i]

| 键 | 含义 |
|---|---|
| `cid` | 候选 id，`scan-<stem前12字符>-<序号>` |
| `detector` / `category` | Slither 检测器与映射类别（`results/a6/detector-mapping.json`） |
| `lines` | 工具给出的行区间 |
| `impact` / `confidence` | Slither 自己的严重度/置信度 |
| `tool_claim` | 工具原文（截断 400 字符） |
| `fn_sig` | 所在函数签名 |
| `model` | `verdict`、`effective_verdict`（被 `triage_checks.py` 覆盖后）、`checks`（覆盖规则与理由）、`category`、`evidence_line`、`evidence_quote`、`reason`、`raw_ok` |
| `advice` | `worth_fixing`、`label`（worth fixing / needs context / not worth fixing / unreviewed）、`confidence_in_advice`、`why`、`how`（三步）、`effort`、`anchor_lines`、`model_reason` |
| `snippet` | 渲染用：`[{n, text}]`，覆盖候选切片行区间 |
| `flow` | `triage_flow.py` 从整份源码读出的确定性证据，按 `kind` 分九种：① `recipient_provenance`（arbitrary-send）—— `state` ∈ open_setter / fixed_at_deploy / fixed_recipient / guarded_setter / caller_controlled / parameter / internal_only / never_assigned / unresolved，附 `call{line,via,expr,value,text}`、`recipient{name,decl,assignments,assignable_by,assignable_by_zh}`；② `reentrancy_order` —— `state` ∈ guarded_by_mutex / effects_before_call / effects_after_call / state_written_after_call / no_state_change / no_state_dependency / call_in_helper / no_external_call，附 `call`、`guard`、`writes[{line,name,text}]`；③ `return_check`（unchecked 族）—— `state` ∈ checked_inline / checked_after / captured_unused / ignored，附 `call`、`captured`、`checked_at`。④ `timestamp_use`（timestamp 族）—— `state` ∈ deadline_compare / value_source，附 `evidence_lines`；⑤ `loop_call`（calls-loop 族）—— `state` ∈ no_loop / constant_bound / attacker_length；⑥ `token_return_flow`（unchecked-transfer）—— `state` ∈ return_checked / balance_checked / token_reverts / token_false / token_unresolved / unchecked，附 `call{line,via,obj,text}` 与 `impl{type,state,file,line,contract,fn}`（`source_index.py` 把代币符号解析到实现文件与函数体；解析不到时为 null）；⑦ `division_precision`（divide-before-multiply）—— `state` ∈ constant_scale / rounding_by_design / yul_division / runtime_division，附 `call{line,den,text}`；⑧ `origin_check`（tx-origin）—— `state` ∈ origin_selfcheck / origin_owner_guard / origin_unused，附 `check{line,op,target,text}`，检查写在修饰符里时另有 `via`；⑨ `arithmetic_safety`（`unguarded-arithmetic` / `unchecked-block-arithmetic` / `possible-div-by-zero` / `narrowing-cast`）—— `state` ∈ safe_checked_08 / safe_safemath / guarded_precondition / unchecked_block_arith / pre08_raw_arith / possible_div_by_zero / unsafe_narrowing_cast / unsettled，附 `call{line,text}` 与 `evidence_lines`。九种都有 `hint`（contradicts / supports / unsettled）、`badge` / `badge_zh`、`summary` / `summary_zh`、`missing`。族不匹配或定位不到调用时为 `null`，页面与导出 HTML 跳过该段 |

## 3. 判定与合并规则

- `model.verdict` 三档语义：confirmed = 切片内看得到构造且有后果；likely = 构造可见但可达性/外部约束需切片外信息；insufficient = 告警依赖的构造不在切片里或属于无害形态。
- `merged.worth_fixing` = verdict confirmed；`needs_context` = likely；`suspect_false_positive` = insufficient；`tool_missed` 预留给模型独立发现。
- `advice.worth_fixing` 与 verdict 一致；`how` 由检测器/类别模板给出（`triage_advice.py`），`model_reason` 保留模型原话。insufficient 的标签是 `insufficient evidence - needs review`（中文"证据不足，待复核"），含义是"摘录不足以定性"，不是"确认无害"。
- `triage_checks` 里的 `missing_access_control` 是唯一的**升格**规则：函数 public/external、写着特权槽（owner/admin/…）、切片里看不到任何校验时，把 unparsed 判成 confirmed。它会用 `source_index` 的继承链解析补一次判断——修饰符或守卫函数定义在基类里时返回 `supports` 并点名，不做升格；守卫函数的扫描范围收在告警所在函数体内。
- `triage_checks` 里 `evidence_card`（按 detector 出九种卡：收款人 / 调用顺序 / 返回值 / 时间戳 / 循环 / 代币返回值 / 除法精度 / 发起点 / 算术安全）只做降级：`hint == contradicts` 时 confirmed → insufficient，`supports` 与 `unsettled` 都不改判，因此不会引入新的假确认。`token_return_flow` 先看告警文件（`return_checked` / `balance_checked`），两者都不成立时再读代币实现：`token_reverts` 才算 contradicts 并降级，`token_false` 只标 supports（「代币会返回 false」离「这条转账真丢了钱」还差调用方是否记账），`token_unresolved` 与旧 `unchecked` 都判 unsettled。

## 4. 已知系统边界

1. `coverage.note` 与 `coverage.recall_categories`：Slither 本身无整数溢出检测器（A7 命中 0/116），现由 Trace 的 `recall_patterns.py`（pre-0.8 无防护算术、`>=0.8` `unchecked { }` 块、窄整型强转、未检除零）与第 9 张 `arithmetic_safety` 证据卡补齐（A7 实测 115/116、SmartBugs 15/15、0.8 干净率 94%，详见 [arith-coverage-scores.json](arith-coverage-scores.json)）。
2. `model.discoveries` 由模式库召回 + 分诊模型判定，覆盖不可与工具告警等同：a17 留出集 4/8、a9 干净子集 7/8、B01-B05 真实工程 5 条候选 4 条成立。召回层的 `missing-access-control` 会沿 `import` 解析基类里的权限修饰符与守卫函数（`inherited=True`），并跳过构造函数；`import` 解析不到的依赖按「无守卫」处理，即可能误报但不漏报。前端一栏固定标 experimental。
3. 分诊模型的 `reason` 常为模板复述，所以前端把 `advice.how` 放在主位、把 `model_reason` 放在引用位置，避免把模板句当分析。

## 5. model.discoveries[i]（独立发现，实验性）

| 键 | 含义 |
|---|---|
| `category` | 模型给出的类别，必须在 10 类词表内 |
| `line` | 证据行号（整文件窗口内的绝对行号） |
| `quote` | 该行原文的子串，机械可核 |
| `checks` | `triage_checks` 的确定性覆盖结果（如 2300 gas），可把 confirmed 改判为 insufficient |
| `source` | 恒为 `pattern_recall+judge`，标明该条不经 Slither |
| `snippet` | 该行 ±4 行的编号源码，供前端渲染 |

召回由 `recall_patterns.py`（14 类确定性静态模式、17 条规则分支，含 4 类本地算术检查，无需 GPU）完成，判定复用分诊适配器 `triage-lora-v5/epoch-1`。已知性能：a17 留出集 4/8 目标、a9 干净子集 7/8、B01-B05 真实工程 5 条候选 4 条成立（A7 算术集补充后达 115/116、SmartBugs 算术 15/15）；multiowned_vulnerable.sol L38 缺 `onlyOwner` 是工具完全看不见、召回 + 判定判对的一例。因此前端把它标为 experimental，并用 `discoveries_note` 说明这一轮到底命中了什么、压制了几条与工具重叠的候选。

## 6. 降级路径（GPU 不可达）

- `triage_status = "unavailable"`：`gpu_reachable()` 在 `local` 模式检查本机 CUDA，或在 `ssh` 模式做 4 s TCP 探测，失败即快速返回、不等待 SSH 超时；整份报告仍会生成，告警保留为 `verdict = "unparsed"`，`counts.unjudged` 计数，前端顶部提示"仅为 Slither 结果"。
- `advice.label = "unreviewed"`：未判定不等于已否定，`how` 换成三步人工核对步骤，不冒充"疑似误报"。
- `discoveries_status = "skipped"`：独立发现与分诊共用同一台机器，机器不在就不跑。

## 7. `findings[].knowledge`

每条 finding 增加 `knowledge` 字段，与 `evidence`（先例检索）并列，构成三段依据：

| 字段 | 含义 |
|---|---|
| `knowledge.definition.swc` | SWC 条目号，如 SWC-107；无映射时为 `-` |
| `knowledge.definition.title` / `.text` / `.consequence` | 标准定义、典型后果 |
| `knowledge.fix.why` / `.steps` / `.effort` | 该类构造的公认修法（模板文本，非本合约推理） |

`evidence[*]` 仍是同类先例（306 条语料，跨类不返回）。页面与 HTML 报告的卡片顺序：标准定义 → 先例 → 修法。

## 8. 多文件工程模式（Project Mode）

`run_pipeline.py --project <dir|unzipped> --name X` 与 `POST /api/review {"filename":"x.zip","zip_base64":"..."}`
产出同一种报告，只是多了一层文件维度：

| 字段 | 含义 |
|---|---|
| `contract.kind` | `"single"` 或 `"project"` |
| `contract.files[]` | 每个 Slither 目标：`path / status(ok|failed) / sha256 / lines / pragma / solc / raw_detectors / candidates / skipped / error` |
| `contract.recall_files[]` | 只被召回覆盖（未编译）的文件，召回不需要字节码 |
| `contract.scanned` / `.failed` / `.remaps` / `.elapsed_seconds` | 统计与生效的 import remap |
| `findings[].source` | `"slither"` 或 `"pattern_recall"`，页面据此区分工具告警与独立发现 |
| `findings[].source_file` | 工程内相对路径；单文件模式为空串 |
| `merged.by_file` | `{相对路径: {findings, detectors, counts}}` |

退出码：0 正常、2 无可扫文件、3 报告已写出但至少一个文件没编译成功（错误按文件写在
`contract.files[].error`，stderr 同步一句可读原因，不出 traceback）。

归档限额（project_intake.py）：20 MB zip、80 MB 解压后、4000 条目、400 个 .sol、单文件 1 MB；
拒绝绝对路径与 `..` 成员（zip-slip），跳过符号链接；`node_modules / .git / out / cache /
artifacts / build / dist / coverage / .github / test / tests / script / scripts` 不选作目标。
默认最多扫 12 个目标（`--max-targets`）。

## 9. 在线按需 GPU 端点

除主报告 `report-*.json` 外，`product_server.py` 另提供两个按需触发的 GPU 端点（同受 4 秒 `gpu_reachable()` 离线探测保护，不可达或 `--no-model` 时返回 HTTP `503`）：

| 端点 | 请求体 | 返回核心字段 | 实现模块 |
|---|---|---|---|
| `POST /api/patch` | `{"job": "<id>", "cid": "<cid>"}` | `cid`、`compiles`、`compile_error`、`solc_version`、`alert_cleared`、`abi_same`、`non_trivial`、`retries`、`elapsed_seconds`、`diff`、`patched_source`、`patched_filename` | `repair_patch.py`（自包含禁 `import` 提示 + 1 次 `solc` 报错重试） |
| `POST /api/discover` | `{"job": "<id>", "mode"?: "single_stage"\|"two_stage", "force"?: bool}` | `mode`（默认 `single_stage`）、`model`、`functions_scanned`、`raw_candidates`、`confirmed_count`、`rejected_count`、`elapsed_seconds`、`findings[]`（`source_file` / `contract` / `func` / `category` / `line` / `quote` / `lens` / `slither_overlap` / `audit_reasoning` / `critic_reasoning` / `critic_summary` / `snippet`）、`rejected[]` | `discover_cot.py`（零样本结构化上下文 + 四步机理 CoT） |
