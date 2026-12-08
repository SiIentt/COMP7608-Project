# Built-in Example Contracts (`demo/examples/`)

> **Language:** English | [中文](README_zh.md)

The main entry point is [`product_server.py`](../product_server.py) in the project root (see [`SETUP_GUIDE.md`](../SETUP_GUIDE.md) for deployment instructions).

This folder stores the **4 built-in one-click Web UI example contracts** self-contained inside the repository (with zero dependency on excluded raw corpora) alongside multi-file regression samples:
- [`reentrancy_insecure.sol`](examples/reentrancy_insecure.sol): Classic Solidity `0.5.17` reentrancy vulnerability (triggers the `reentrancy_order` evidence card and self-contained 7B patch generation via `/api/patch`).
- [`CompletionRate.sol`](examples/CompletionRate.sol): Solidity `0.8.20` integer division-before-multiplication precision defect (triggers the `division_precision` evidence card).
- [`blackjack.sol`](examples/blackjack.sol): Solidity `0.4.9` multi-detector contract (6 alerts spanning `timestamp`, `bad_randomness`, and `calls`).
- [`insecure_transfer.sol`](examples/insecure_transfer.sol): Solidity `0.4.10` pre-0.8 integer overflow (caught by Trace's local static arithmetic recall and verified by the 9th `arithmetic_safety` evidence card).
