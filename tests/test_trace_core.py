"""Zero-GPU behavioral regression tests for Trace core modules.

Run:
    python -B -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import gpu_config
import product_server
import recall_patterns
import triage_checks
import triage_flow


def _snippet(lines, lo=1, hi=None):
    end = hi or len(lines)
    return [{"n": n, "text": lines[n - 1]} for n in range(lo, min(end, len(lines)) + 1)]


class EvidenceCardBehaviorTests(unittest.TestCase):
    def test_01_reentrancy_real_and_mutex_downgrade(self):
        dao = ROOT / "tests/fixtures/reentrancy_dao.sol"
        dao_lines = dao.read_text(encoding="utf-8").splitlines()
        fl = triage_flow.evidence("reentrancy-eth", [18], "withdrawAll()", dao_lines, path=dao, project_root=dao.parent)
        self.assertIsNotNone(fl)
        self.assertEqual(fl["kind"], "reentrancy_order")
        self.assertEqual(fl["state"], "effects_after_call")
        self.assertEqual(fl["hint"], "supports")

        etherpot = ROOT / "tests/fixtures/etherpot_lotto.sol"
        ep_lines = etherpot.read_text(encoding="utf-8").splitlines()
        fl_ep = triage_flow.evidence("reentrancy-eth", [141], "", ep_lines, path=etherpot, project_root=etherpot.parent)
        self.assertIsNotNone(fl_ep)
        self.assertEqual(fl_ep["kind"], "reentrancy_order")
        self.assertEqual(fl_ep["state"], "no_state_change")

        guarded = [
            "pragma solidity ^0.8.20;",
            "contract SafeBank {",
            "    bool private locked;",
            "    mapping(address => uint256) public bal;",
            "    modifier nonReentrant() { require(!locked); locked = true; _; locked = false; }",
            "    function withdraw() external nonReentrant {",
            "        uint256 a = bal[msg.sender];",
            "        (bool ok, ) = msg.sender.call{value: a}(\"\");",
            "        require(ok);",
            "        bal[msg.sender] = 0;",
            "    }",
            "}",
        ]
        fl_g = triage_flow.evidence("reentrancy-eth", [8], "withdraw()", guarded)
        self.assertEqual(fl_g["state"], "guarded_by_mutex")
        self.assertEqual(fl_g["hint"], "contradicts")
        checks = triage_checks.checks_for("reentrancy-eth", [8], _snippet(guarded), "confirmed", guarded, "withdraw()")
        self.assertEqual(triage_checks.effective_verdict(checks, "confirmed"), "insufficient")

    def test_02_return_check_real_and_checked(self):
        unck = ROOT / "tests/fixtures/unchecked_return_value.sol"
        lines = unck.read_text(encoding="utf-8").splitlines()
        fl = triage_flow.evidence("unchecked-lowlevel", [15], "", lines, path=unck, project_root=unck.parent)
        self.assertIsNotNone(fl)
        self.assertEqual(fl["kind"], "return_check")
        self.assertEqual(fl["state"], "ignored")

        checked = [
            "pragma solidity ^0.5.17;",
            "contract Forwarder {",
            "    function sendEth(address payable to) external payable {",
            "        require(to.send(msg.value), \"failed\");",
            "    }",
            "}",
        ]
        fl_ok = triage_flow.evidence("unchecked-send", [4], "sendEth(address)", checked)
        self.assertEqual(fl_ok["kind"], "return_check")
        self.assertEqual(fl_ok["state"], "checked_inline")
        self.assertEqual(fl_ok["hint"], "contradicts")

    def test_03_recipient_provenance_fixed_vs_open(self):
        fixed_src = [
            "pragma solidity ^0.8.20;",
            "contract FeeSink {",
            "    address payable public treasury;",
            "    constructor(address payable _treasury) { treasury = _treasury; }",
            "    function sweep() external {",
            "        treasury.transfer(address(this).balance);",
            "    }",
            "}",
        ]
        fl = triage_flow.evidence("arbitrary-send-eth", [6], "sweep()", fixed_src)
        self.assertIsNotNone(fl)
        self.assertEqual(fl["kind"], "recipient_provenance")
        self.assertEqual(fl["state"], "fixed_at_deploy")
        self.assertEqual(fl["hint"], "contradicts")
        checks = triage_checks.checks_for("arbitrary-send-eth", [6], _snippet(fixed_src), "confirmed", fixed_src, "sweep()")
        self.assertEqual(triage_checks.effective_verdict(checks, "confirmed"), "insufficient")

    def test_04_origin_check_selfcheck_vs_owner(self):
        selfcheck_src = [
            "pragma solidity ^0.8.20;",
            "contract HumanOnly {",
            "    function ping() external view returns (bool) {",
            "        require(tx.origin == msg.sender);",
            "        return true;",
            "    }",
            "}",
        ]
        fl_self = triage_flow.evidence("tx-origin", [4], "ping()", selfcheck_src)
        self.assertIsNotNone(fl_self)
        self.assertEqual(fl_self["kind"], "origin_check")
        self.assertEqual(fl_self["state"], "origin_selfcheck")
        self.assertEqual(fl_self["hint"], "contradicts")

        phish = ROOT / "tests/fixtures/phishable.sol"
        ph_lines = phish.read_text(encoding="utf-8").splitlines()
        line_no = next(i for i, l in enumerate(ph_lines, 1) if "tx.origin" in l)
        fl_ph = triage_flow.evidence("tx-origin", [line_no], "withdrawAll(address)", ph_lines, path=phish, project_root=phish.parent)
        self.assertEqual(fl_ph["kind"], "origin_check")
        self.assertEqual(fl_ph["state"], "origin_owner_guard")
        self.assertEqual(fl_ph["hint"], "supports")

    def test_05_timestamp_use_deadline_vs_value(self):
        ts_src = [
            "pragma solidity ^0.8.20;",
            "contract Sale {",
            "    uint256 public deadline;",
            "    uint256 public seed;",
            "    function bid() external payable {",
            "        require(block.timestamp <= deadline, \"ended\");",
            "    }",
            "    function draw() external returns (bytes32) {",
            "        seed = block.timestamp;",
            "        return keccak256(abi.encodePacked(seed));",
            "    }",
            "}",
        ]
        fl_dl = triage_flow.evidence("timestamp", [6], "bid()", ts_src)
        self.assertEqual(fl_dl["kind"], "timestamp_use")
        self.assertEqual(fl_dl["state"], "deadline_compare")
        self.assertEqual(fl_dl["hint"], "contradicts")

        fl_val = triage_flow.evidence("timestamp", [9], "draw()", ts_src)
        self.assertEqual(fl_val["kind"], "timestamp_use")
        self.assertEqual(fl_val["state"], "value_source")
        self.assertEqual(fl_val["hint"], "supports")

    def test_06_loop_call_constant_vs_attacker_length(self):
        loop_src = [
            "pragma solidity ^0.8.20;",
            "contract Payouts {",
            "    address payable[] public users;",
            "    function payFixed() external {",
            "        for (uint256 i = 0; i < 3; i++) {",
            "            users[i].transfer(1);",
            "        }",
            "    }",
            "    function payAll() external {",
            "        for (uint256 i = 0; i < users.length; i++) {",
            "            users[i].transfer(1);",
            "        }",
            "    }",
            "}",
        ]
        fl_c = triage_flow.evidence("calls-loop", [6], "payFixed()", loop_src)
        self.assertEqual(fl_c["kind"], "loop_call")
        self.assertEqual(fl_c["state"], "constant_bound")
        self.assertEqual(fl_c["hint"], "contradicts")

        fl_d = triage_flow.evidence("calls-loop", [11], "payAll()", loop_src)
        self.assertEqual(fl_d["kind"], "loop_call")
        self.assertEqual(fl_d["state"], "attacker_length")
        self.assertEqual(fl_d["hint"], "unsettled")

    def test_07_token_return_flow(self):
        tok_src = [
            "pragma solidity ^0.8.20;",
            "interface IERC20 { function transfer(address to, uint256 v) external returns (bool); }",
            "contract Vault {",
            "    IERC20 public token;",
            "    function good(address to, uint256 v) external {",
            "        require(token.transfer(to, v));",
            "    }",
            "    function bad(address to, uint256 v) external {",
            "        token.transfer(to, v);",
            "    }",
            "}",
        ]
        fl_g = triage_flow.evidence("unchecked-transfer", [6], "good(address,uint256)", tok_src)
        self.assertEqual(fl_g["kind"], "token_return_flow")
        self.assertEqual(fl_g["state"], "return_checked")
        self.assertEqual(fl_g["hint"], "contradicts")

        fl_b = triage_flow.evidence("unchecked-transfer", [9], "bad(address,uint256)", tok_src)
        self.assertEqual(fl_b["kind"], "token_return_flow")
        self.assertIn(fl_b["state"], ("unchecked", "token_unresolved"))

    def test_08_division_precision_example(self):
        comp = ROOT / "demo/examples/CompletionRate.sol"
        lines = comp.read_text(encoding="utf-8").splitlines()
        fl = triage_flow.evidence("divide-before-multiply", [8], "percent(uint32,uint32)", lines, path=comp, project_root=comp.parent)
        self.assertIsNotNone(fl)
        self.assertEqual(fl["kind"], "division_precision")
        self.assertTrue(triage_flow.summary_zh(fl))

    def test_09_arithmetic_safety_and_recall_filters(self):
        insec = ROOT / "demo/examples/insecure_transfer.sol"
        insec_lines = insec.read_text(encoding="utf-8").splitlines()
        rec = recall_patterns.build(insec, "rec-insec")
        self.assertTrue(any(r["detector"] == "unguarded-arithmetic" for r in rec))
        fl = triage_flow.evidence("unguarded-arithmetic", [18], "", insec_lines, path=insec, project_root=insec.parent)
        self.assertEqual(fl["kind"], "arithmetic_safety")
        self.assertEqual(fl["state"], "pre08_raw_arith")
        self.assertEqual(fl["hint"], "supports")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            modern = td_path / "ModernArith.sol"
            modern.write_text(
                "pragma solidity ^0.8.20;\n"
                "contract ModernArith {\n"
                "    function sumLoop(uint256 n) external pure returns (uint256 s) {\n"
                "        for (uint256 i = 0; i < n; ) {\n"
                "            s += i;\n"
                "            unchecked { ++i; }\n"
                "        }\n"
                "    }\n"
                "    function badSub(uint256 a, uint256 b) external pure returns (uint256) {\n"
                "        unchecked { return a - b; }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            mod_lines = modern.read_text(encoding="utf-8").splitlines()
            mod_rec = recall_patterns.build(modern, "rec-mod")
            unch = [r for r in mod_rec if r["detector"] == "unchecked-block-arithmetic"]
            # Loop counter `unchecked { ++i; }` must be skipped while `unchecked { return a - b; }` is caught
            self.assertEqual(len(unch), 1)
            self.assertEqual(unch[0]["lines"][0], 10)
            fl_u = triage_flow.evidence("unchecked-block-arithmetic", unch[0]["lines"], "", mod_lines)
            self.assertEqual(fl_u["kind"], "arithmetic_safety")
            self.assertEqual(fl_u["state"], "unchecked_block_arith")

            safemath = td_path / "SafeToken05.sol"
            safemath.write_text(
                "pragma solidity ^0.5.0;\n"
                "import \"./SafeMath.sol\";\n"
                "contract SafeToken05 {\n"
                "    using SafeMath for uint256;\n"
                "    mapping(address => uint256) public bal;\n"
                "    function mint(uint256 v) public { bal[msg.sender] = bal[msg.sender].add(v); }\n"
                "}\n",
                encoding="utf-8",
            )
            sm_rec = recall_patterns.build(safemath, "rec-sm")
            self.assertFalse(any(r["detector"] == "unguarded-arithmetic" for r in sm_rec))

    def test_10_inherited_guard_suppression_and_config(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Base.sol").write_text(
                "pragma solidity ^0.8.20;\n"
                "contract Base {\n"
                "    address public owner;\n"
                "    modifier onlyOwner() { require(msg.sender == owner); _; }\n"
                "}\n",
                encoding="utf-8",
            )
            child = root / "Child.sol"
            child.write_text(
                "pragma solidity ^0.8.20;\n"
                "import \"./Base.sol\";\n"
                "contract Child is Base {\n"
                "    function setOwner(address n) external onlyOwner { owner = n; }\n"
                "}\n",
                encoding="utf-8",
            )
            child_lines = child.read_text(encoding="utf-8").splitlines()
            checks = triage_checks.checks_for(
                "missing-access-control", [4], _snippet(child_lines), "unparsed",
                child_lines, "setOwner(address)", path=child, project_root=root,
            )
            self.assertNotEqual(triage_checks.effective_verdict(checks, "unparsed"), "confirmed")

        # Verify all 4 one-click product examples exist and portable gpu_config env overrides work
        self.assertEqual(len(product_server.EXAMPLES), 4)
        for ex in product_server.EXAMPLES:
            self.assertTrue(Path(ex["path"]).exists(), ex["path"])

        info = gpu_config.check_environment()
        self.assertIn("ok", info["slither"])
        self.assertEqual(len(info["solc"]["demo_required"]), 4)
        self.assertIn("unpacked", info["adapter"])
        self.assertIn("archive_ready", info["adapter"])

        old_env = {k: os.environ.get(k) for k in ("TRACE_EXEC_MODE", "TRACE_SSH_HOST", "TRACE_SSH_PORT")}
        try:
            os.environ["TRACE_EXEC_MODE"] = "ssh"
            os.environ.pop("TRACE_SSH_HOST", None)
            self.assertFalse(gpu_config.gpu_reachable())
            os.environ["TRACE_SSH_HOST"] = "prof@gpu.example.edu"
            os.environ["TRACE_SSH_PORT"] = "2222"
            self.assertEqual(gpu_config.exec_mode(), "ssh")
            self.assertEqual(gpu_config.remote_host(), "prof@gpu.example.edu")
            self.assertEqual(gpu_config.ssh_port(), "2222")
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
