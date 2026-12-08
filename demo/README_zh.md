# 内置示例合约目录（`demo/examples/`）

> **语言：** [English](README.md) | 中文

当前产品主入口为项目根目录的 [`product_server.py`](../product_server.py)（启动方式详见 [`SETUP_GUIDE_zh.md`](../SETUP_GUIDE_zh.md)）。

本目录保留前端 **4 个一键示例合约**（已全部内置于本地目录，不依赖外部原始数据集）及若干回归样本：
- [`reentrancy_insecure.sol`](examples/reentrancy_insecure.sol)：Solidity `0.5.17` 经典重入漏洞示例（触发 `reentrancy_order` 证据卡与 7B 自包含补丁生成）。
- [`CompletionRate.sol`](examples/CompletionRate.sol)：Solidity `0.8.20` 整数除法精度示例（触发 `division_precision` 证据卡）。
- [`blackjack.sol`](examples/blackjack.sol)：Solidity `0.4.9` 多告警综合合约（6 条告警，含 `timestamp` / `bad_randomness` / `calls` 等）。
- [`insecure_transfer.sol`](examples/insecure_transfer.sol)：Solidity `0.4.10` 算术溢出示例（由 Trace 本地静态算术召回命中，展示第 9 种 `arithmetic_safety` 证据卡）。
