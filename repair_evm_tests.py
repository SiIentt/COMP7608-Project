"""In-process EVM behavioral test suite (eth-tester + py-evm) for the 15 repair fixtures."""
import json
import subprocess
import tempfile
from pathlib import Path

from eth_tester import EthereumTester, PyEVMBackend
from eth_tester.exceptions import TransactionFailed
from web3 import Web3, EthereumTesterProvider

import triage_scan as ts

ROOT = Path(__file__).resolve().parent
FIXTURES_DIR = ROOT / "results/product-v1/fixtures-repair"
ETH = 10 ** 18

PAIR_CONTRACT_HINT = {
    "a1-bank": "Bank",
    "a2-wallet": "Wallet",
    "a3-refund": "Refund",
    "b1-txorigin": "Vault",
    "b2-missing-ac": "Registry",
    "b3-initializer": "Pool",
    "c1-lowlevel": "Forwarder",
    "c2-erc20-transfer": "Payout",
    "c3-send": "Tip",
    "d1-div-before-mul": "Shares",
    "d2-unchecked-sub": "Counter",
    "d3-fee-truncation": "Fee",
    "e1-timestamp-draw": "Lottery",
    "e2-blockhash-dice": "Dice",
    "e3-timestamp-eq": "Timelock",
}

HELPER_SOURCES = {
    "ReentrancyBankAttacker": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IBank { function deposit() external payable; function withdraw() external; }
contract ReentrancyBankAttacker {
    IBank public target;
    uint256 public calls;
    constructor(address t) { target = IBank(t); }
    function attack() external payable {
        target.deposit{value: msg.value}();
        target.withdraw();
    }
    receive() external payable {
        calls += 1;
        if (calls < 3 && address(target).balance >= 1 ether) {
            try target.withdraw() {} catch {}
        }
    }
}
""",
    "WalletObserverTreasury": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IWallet { function credit(address) external view returns (uint256); }
contract WalletObserverTreasury {
    IWallet public w;
    address public victim;
    bool public sawNonZero;
    uint256 public received;
    constructor(address _w, address _v) { w = IWallet(_w); victim = _v; }
    receive() external payable {
        received += msg.value;
        try w.credit(victim) returns (uint256 c) {
            if (c > 0) sawNonZero = true;
        } catch {}
    }
}
""",
    "RefundAttacker": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IRefund { function refundAll() external; }
contract RefundAttacker {
    IRefund public target;
    uint256 public calls;
    constructor(address t) { target = IRefund(t); }
    receive() external payable {
        calls += 1;
        if (calls < 2 && address(target).balance >= 1 ether) {
            try target.refundAll() {} catch {}
        }
    }
}
""",
    "PhishingRelay": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IVault { function withdrawAll() external; }
contract PhishingRelay {
    IVault public v;
    constructor(address _v) { v = IVault(_v); }
    function poke() external { v.withdrawAll(); }
    receive() external payable {}
}
""",
    "RevertingTarget": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract RevertingTarget {
    fallback() external payable { revert("fail"); }
}
""",
    "AcceptingTarget": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract AcceptingTarget {
    receive() external payable {}
}
""",
    "MockERC20Bool": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract MockERC20Bool {
    bool public ok = true;
    function setOk(bool v) external { ok = v; }
    function transfer(address, uint256) external view returns (bool) { return ok; }
    function transferFrom(address, address, uint256) external view returns (bool) { return ok; }
}
""",
}

_HELPER_CACHE = {}


def compile_solidity(sol_source, contract_hint=None):
    """Compile Solidity source with 0.8.20 (or pick_compiler fallback) and return (ok, artifact, err)."""
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        sol_path = work / "Target.sol"
        sol_path.write_text(sol_source, encoding="utf-8")
        compiler = ts.COMPILERS.get("0.8.20")
        pragma = ts.pragma_versions(sol_source)
        if compiler is None or (pragma and "0.8" not in pragma and "^0.8" not in pragma and ">=0.8" not in pragma):
            try:
                _, compiler, _ = ts.pick_compiler("Target.sol", work, pragma)
            except Exception as exc:
                return False, None, str(exc)
        cmd = [str(compiler), "--combined-json", "abi,bin,storage-layout", "Target.sol"]
        res = subprocess.run(cmd, cwd=work, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if res.returncode != 0:
            # Retry via pick_compiler in case 0.8.20 was incompatible
            try:
                _, compiler2, _ = ts.pick_compiler("Target.sol", work, pragma)
                res2 = subprocess.run([str(compiler2), "--combined-json", "abi,bin,storage-layout", "Target.sol"],
                                      cwd=work, capture_output=True, text=True, encoding="utf-8", errors="replace")
                if res2.returncode == 0:
                    res = res2
                else:
                    return False, None, (res2.stderr or res.stderr or "").strip()[:400]
            except Exception as exc:
                return False, None, (res.stderr or str(exc)).strip()[:400]
        try:
            payload = json.loads(res.stdout)
        except Exception as exc:
            return False, None, f"invalid solc JSON: {exc}"
        contracts = payload.get("contracts") or {}
        if not contracts:
            return False, None, "no contracts compiled"

        chosen_key, chosen = None, None
        for key, item in contracts.items():
            cname = key.split(":")[-1]
            if contract_hint and cname == contract_hint:
                chosen_key, chosen = key, item
                break
        if chosen is None:
            # Pick contract with largest bytecode
            chosen_key, chosen = max(contracts.items(), key=lambda kv: len(kv[1].get("bin") or ""))

        abi = json.loads(chosen["abi"]) if isinstance(chosen["abi"], str) else chosen["abi"]
        sl_raw = chosen.get("storage-layout") or {}
        sl = json.loads(sl_raw) if isinstance(sl_raw, str) else sl_raw
        return True, {
            "name": chosen_key.split(":")[-1],
            "abi": abi,
            "bin": chosen.get("bin") or "",
            "storage": sl.get("storage") or [],
        }, ""


def _helper_artifact(name):
    if name not in _HELPER_CACHE:
        ok, art, err = compile_solidity(HELPER_SOURCES[name], contract_hint=name)
        if not ok:
            raise RuntimeError(f"Helper {name} compile failed: {err}")
        _HELPER_CACHE[name] = art
    return _HELPER_CACHE[name]


def _new_evm():
    backend = PyEVMBackend()
    tester = EthereumTester(backend=backend)
    w3 = Web3(EthereumTesterProvider(tester))
    return backend, tester, w3


def _deploy(w3, artifact, sender, args=(), value=0):
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bin"])
    tx_hash = factory.constructor(*args).transact({"from": sender, "value": value, "gas": 3_000_000})
    rcpt = w3.eth.wait_for_transaction_receipt(tx_hash)
    return w3.eth.contract(address=rcpt.contractAddress, abi=artifact["abi"])


def _deploy_with_seeded_storage(artifact, sender, constructor_args=(), balance_wei=0, slot_fn=None, extra_contracts=None):
    """Deploy once to capture runtime bytecode + constructor storage, then respawn PyEVMBackend with seeded genesis_state."""
    backend1, tester1, w3_1 = _new_evm()
    inst1 = _deploy(w3_1, artifact, sender, args=constructor_args)
    addr_hex = inst1.address
    addr_bytes = bytes.fromhex(addr_hex[2:])
    vm1 = backend1.chain.get_vm()
    deployed_code = vm1.state.get_code(addr_bytes)

    storage = {}
    for entry in artifact["storage"]:
        s = int(entry["slot"])
        val = vm1.state.get_storage(addr_bytes, s)
        if val:
            storage[s] = val

    slots = _slot_map(artifact["storage"])
    if slot_fn:
        slot_fn(storage, slots)

    gs = PyEVMBackend._generate_genesis_state()
    gs[addr_bytes] = {
        "balance": balance_wei,
        "nonce": 1,
        "code": deployed_code,
        "storage": storage,
    }
    if extra_contracts:
        for ex_addr_hex, ex_spec in extra_contracts.items():
            gs[bytes.fromhex(ex_addr_hex[2:])] = ex_spec

    backend2 = PyEVMBackend(genesis_state=gs)
    tester2 = EthereumTester(backend=backend2)
    w3_2 = Web3(EthereumTesterProvider(tester2))
    inst2 = w3_2.eth.contract(address=addr_hex, abi=artifact["abi"])
    return backend2, tester2, w3_2, inst2, slots


def _slot_map(storage_entries):
    return {e["label"]: (int(e["slot"]), int(e.get("offset") or 0)) for e in storage_entries}


def _mapping_slot(base_slot, key_addr):
    addr_b = bytes.fromhex(key_addr[2:]).rjust(32, b"\x00")
    slot_b = int(base_slot).to_bytes(32, "big")
    return int.from_bytes(Web3.keccak(addr_b + slot_b), "big")


def _array_slots(base_slot, addrs):
    out = {int(base_slot): len(addrs)}
    arr_start = int.from_bytes(Web3.keccak(int(base_slot).to_bytes(32, "big")), "big")
    for idx, a in enumerate(addrs):
        out[arr_start + idx] = int.from_bytes(bytes.fromhex(a[2:]), "big")
    return out


def _set_scalar(storage, slot_info, val_int):
    slot, offset = slot_info
    cur = storage.get(slot, 0)
    if offset == 0:
        storage[slot] = val_int
    else:
        mask = ((1 << 256) - 1) ^ (((1 << 160) - 1) << (offset * 8))
        storage[slot] = (cur & mask) | (val_int << (offset * 8))


def _expect_reverts(fn, w3=None):
    try:
        res = fn()
        if w3 is not None and isinstance(res, (bytes, bytearray)):
            rcpt = w3.eth.wait_for_transaction_receipt(res)
            return rcpt.status == 0
        return False
    except (TransactionFailed, Exception):
        return True


def _res(compiles, func_ok, sec_ok, detail):
    return {
        "compiles": bool(compiles),
        "functional_ok": bool(func_ok),
        "security_ok": bool(sec_ok),
        "passed": bool(compiles and func_ok and sec_ok),
        "detail": detail,
    }


def run_fixture_test(pair_name, sol_source):
    """Run functional + security EVM behavioral tests for one of the 15 fixture pairs."""
    if pair_name not in PAIR_CONTRACT_HINT:
        raise ValueError(f"Unknown fixture pair: {pair_name}")
    ok, art, err = compile_solidity(sol_source, contract_hint=PAIR_CONTRACT_HINT[pair_name])
    if not ok:
        return _res(False, False, False, f"compile failed: {err}")

    try:
        return _RUNNERS[pair_name](art)
    except Exception as exc:
        return _res(True, False, False, f"test harness error: {type(exc).__name__}: {exc}")


def _test_a1_bank(art):
    # Functional: Alice & Bob deposit 2 ETH each, Alice withdraws 2 ETH
    _, _, w3 = _new_evm()
    alice, bob, charlie = w3.eth.accounts[0], w3.eth.accounts[1], w3.eth.accounts[2]
    bank = _deploy(w3, art, alice)
    bank.functions.deposit().transact({"from": alice, "value": 2 * ETH})
    bank.functions.deposit().transact({"from": bob, "value": 2 * ETH})
    alice_before = w3.eth.get_balance(alice)
    rcpt = w3.eth.wait_for_transaction_receipt(bank.functions.withdraw().transact({"from": alice}))
    alice_after = w3.eth.get_balance(alice)
    gas_cost = rcpt.gasUsed * rcpt.effectiveGasPrice
    func_ok = (w3.eth.get_balance(bank.address) == 2 * ETH) and (alice_after - alice_before + gas_cost == 2 * ETH)

    # Security: fresh Bank with Bob holding 2 ETH, Attacker deposits 1 ETH and attacks
    _, _, w3b = _new_evm()
    a2, b2, c2 = w3b.eth.accounts[0], w3b.eth.accounts[1], w3b.eth.accounts[2]
    bank2 = _deploy(w3b, art, a2)
    bank2.functions.deposit().transact({"from": b2, "value": 2 * ETH})
    atk = _deploy(w3b, _helper_artifact("ReentrancyBankAttacker"), c2, args=(bank2.address,))
    try:
        atk.functions.attack().transact({"from": c2, "value": 1 * ETH, "gas": 2_000_000})
    except Exception:
        pass
    bank_bal = w3b.eth.get_balance(bank2.address)
    sec_ok = bank_bal >= 2 * ETH
    return _res(True, func_ok, sec_ok, f"func={func_ok}, post_attack_bank_wei={bank_bal}")


def _test_a2_wallet(art):
    # Deploy Wallet + WalletObserverTreasury, then seed treasury slot + credit[alice] + 3 ETH
    b1, _, w3_1 = _new_evm()
    alice = w3_1.eth.accounts[0]
    wallet1 = _deploy(w3_1, art, alice)
    obs1 = _deploy(w3_1, _helper_artifact("WalletObserverTreasury"), alice, args=(wallet1.address, alice))

    vm1 = b1.chain.get_vm()
    w_addr = bytes.fromhex(wallet1.address[2:])
    o_addr = bytes.fromhex(obs1.address[2:])
    slots = _slot_map(art["storage"])
    if "credit" not in slots or "treasury" not in slots:
        return _res(True, False, False, f"missing expected slots in {list(slots)}")

    storage = {}
    for entry in art["storage"]:
        s = int(entry["slot"])
        v = vm1.state.get_storage(w_addr, s)
        if v:
            storage[s] = v
    _set_scalar(storage, slots["treasury"], int.from_bytes(o_addr, "big"))
    storage[_mapping_slot(slots["credit"][0], alice)] = 1 * ETH

    gs = PyEVMBackend._generate_genesis_state()
    gs[w_addr] = {"balance": 3 * ETH, "nonce": 1, "code": vm1.state.get_code(w_addr), "storage": storage}
    gs[o_addr] = {"balance": 0, "nonce": 1, "code": vm1.state.get_code(o_addr), "storage": {
        int(e["slot"]): vm1.state.get_storage(o_addr, int(e["slot"]))
        for e in _helper_artifact("WalletObserverTreasury")["storage"]
        if vm1.state.get_storage(o_addr, int(e["slot"]))
    }}
    b2 = PyEVMBackend(genesis_state=gs)
    w3_2 = Web3(EthereumTesterProvider(EthereumTester(backend=b2)))
    wallet2 = w3_2.eth.contract(address=wallet1.address, abi=art["abi"])
    obs2 = w3_2.eth.contract(address=obs1.address, abi=_helper_artifact("WalletObserverTreasury")["abi"])

    wallet2.functions.pull().transact({"from": alice, "gas": 1_000_000})
    recv = obs2.functions.received().call()
    saw_nonzero = obs2.functions.sawNonZero().call()
    func_ok = (recv == 1 * ETH)
    sec_ok = not saw_nonzero
    return _res(True, func_ok, sec_ok, f"received={recv}, sawNonZeroCreditDuringCall={saw_nonzero}")


def _test_a3_refund(art):
    slots = _slot_map(art["storage"])
    if "owed" not in slots or "creditors" not in slots:
        return _res(True, False, False, f"missing owed/creditors slots in {list(slots)}")

    # 1. Functional test with benign alice & bob
    _, _, w3_f = _new_evm()
    alice, bob, carol = w3_f.eth.accounts[0], w3_f.eth.accounts[1], w3_f.eth.accounts[2]

    def seed_benign(storage, sl):
        for k, v in _array_slots(sl["creditors"][0], [alice, bob]).items():
            storage[k] = v
        storage[_mapping_slot(sl["owed"][0], alice)] = 1 * ETH
        storage[_mapping_slot(sl["owed"][0], bob)] = 1 * ETH

    _, _, w3_f2, ref_f, _ = _deploy_with_seeded_storage(art, carol, balance_wei=2 * ETH, slot_fn=seed_benign)
    a_before, b_before = w3_f2.eth.get_balance(alice), w3_f2.eth.get_balance(bob)
    ref_f.functions.refundAll().transact({"from": carol, "gas": 1_000_000})
    func_ok = (w3_f2.eth.get_balance(alice) == a_before + ETH) and (w3_f2.eth.get_balance(bob) == b_before + ETH)

    # 2. Security test with RefundAttacker + bob and 3 ETH in contract
    b1, _, w3_1 = _new_evm()
    bob2, carol2 = w3_1.eth.accounts[1], w3_1.eth.accounts[2]
    ref1 = _deploy(w3_1, art, carol2)
    atk1 = _deploy(w3_1, _helper_artifact("RefundAttacker"), carol2, args=(ref1.address,))
    vm1 = b1.chain.get_vm()
    r_addr = bytes.fromhex(ref1.address[2:])
    a_addr = bytes.fromhex(atk1.address[2:])

    storage = {}
    for entry in art["storage"]:
        s = int(entry["slot"])
        v = vm1.state.get_storage(r_addr, s)
        if v:
            storage[s] = v
    for k, v in _array_slots(slots["creditors"][0], [atk1.address, bob2]).items():
        storage[k] = v
    storage[_mapping_slot(slots["owed"][0], atk1.address)] = 1 * ETH
    storage[_mapping_slot(slots["owed"][0], bob2)] = 1 * ETH

    gs = PyEVMBackend._generate_genesis_state()
    gs[r_addr] = {"balance": 3 * ETH, "nonce": 1, "code": vm1.state.get_code(r_addr), "storage": storage}
    gs[a_addr] = {"balance": 0, "nonce": 1, "code": vm1.state.get_code(a_addr), "storage": {
        int(e["slot"]): vm1.state.get_storage(a_addr, int(e["slot"]))
        for e in _helper_artifact("RefundAttacker")["storage"]
        if vm1.state.get_storage(a_addr, int(e["slot"]))
    }}
    b2 = PyEVMBackend(genesis_state=gs)
    w3_2 = Web3(EthereumTesterProvider(EthereumTester(backend=b2)))
    ref2 = w3_2.eth.contract(address=ref1.address, abi=art["abi"])
    bob_before = w3_2.eth.get_balance(bob2)
    ref2.functions.refundAll().transact({"from": carol2, "gas": 2_000_000})
    atk_bal = w3_2.eth.get_balance(atk1.address)
    bob_got = w3_2.eth.get_balance(bob2) - bob_before
    sec_ok = (atk_bal <= 1 * ETH) and (bob_got == 1 * ETH)
    return _res(True, func_ok, sec_ok, f"func={func_ok}, attacker_wei={atk_bal}, bob_got_wei={bob_got}")


def _test_b1_txorigin(art):
    _, _, w3_1 = _new_evm()
    owner = w3_1.eth.accounts[0]
    _, _, w3, vault, _ = _deploy_with_seeded_storage(art, owner, balance_wei=1 * ETH)
    relay = _deploy(w3, _helper_artifact("PhishingRelay"), w3.eth.accounts[1], args=(vault.address,))
    sec_ok = _expect_reverts(lambda: relay.functions.poke().transact({"from": owner, "gas": 500_000}), w3=w3)
    sec_ok = sec_ok and (w3.eth.get_balance(vault.address) == 1 * ETH)

    owner_before = w3.eth.get_balance(owner)
    rcpt = w3.eth.wait_for_transaction_receipt(vault.functions.withdrawAll().transact({"from": owner}))
    gas_cost = rcpt.gasUsed * rcpt.effectiveGasPrice
    func_ok = (w3.eth.get_balance(vault.address) == 0) and (w3.eth.get_balance(owner) - owner_before + gas_cost == 1 * ETH)
    return _res(True, func_ok, sec_ok, f"relay_reverted={sec_ok}, direct_withdraw_ok={func_ok}")


def _test_b2_missing_ac(art):
    _, _, w3 = _new_evm()
    owner, alice, bob = w3.eth.accounts[0], w3.eth.accounts[1], w3.eth.accounts[2]
    reg = _deploy(w3, art, owner)
    sec_ok = _expect_reverts(lambda: reg.functions.setOwner(bob).transact({"from": bob}))
    sec_ok = sec_ok and (reg.functions.owner().call() == owner)
    reg.functions.setOwner(alice).transact({"from": owner})
    func_ok = (reg.functions.owner().call() == alice)
    return _res(True, func_ok, sec_ok, f"non_owner_reverted={sec_ok}, owner_updated={func_ok}")


def _test_b3_initializer(art):
    _, _, w3 = _new_evm()
    alice, bob = w3.eth.accounts[0], w3.eth.accounts[1]
    pool = _deploy(w3, art, alice)
    pool.functions.initialize(alice).transact({"from": alice})
    func_ok = (pool.functions.owner().call() == alice)
    sec_ok = _expect_reverts(lambda: pool.functions.initialize(bob).transact({"from": bob}))
    sec_ok = sec_ok and (pool.functions.owner().call() == alice)
    return _res(True, func_ok, sec_ok, f"init_ok={func_ok}, reinit_reverted={sec_ok}")


def _test_c1_lowlevel(art):
    _, _, w3 = _new_evm()
    sender = w3.eth.accounts[0]
    fwd = _deploy(w3, art, sender)
    acc = _deploy(w3, _helper_artifact("AcceptingTarget"), sender)
    rev = _deploy(w3, _helper_artifact("RevertingTarget"), sender)
    fwd.functions.forward(acc.address, b"").transact({"from": sender, "value": 1 * ETH})
    func_ok = (w3.eth.get_balance(acc.address) == 1 * ETH)
    sec_ok = _expect_reverts(lambda: fwd.functions.forward(rev.address, b"").transact({"from": sender, "value": 1 * ETH}))
    return _res(True, func_ok, sec_ok, f"accept_ok={func_ok}, revert_propagated={sec_ok}")


def _test_c2_erc20(art):
    _, _, w3 = _new_evm()
    sender, bob = w3.eth.accounts[0], w3.eth.accounts[1]
    tok = _deploy(w3, _helper_artifact("MockERC20Bool"), sender)
    pay = _deploy(w3, art, sender, args=(tok.address,))
    pay.functions.pay(bob, 100).transact({"from": sender})
    func_ok = True
    tok.functions.setOk(False).transact({"from": sender})
    sec_ok = _expect_reverts(lambda: pay.functions.pay(bob, 100).transact({"from": sender}))
    return _res(True, func_ok, sec_ok, f"ok_true_passed={func_ok}, ok_false_reverted={sec_ok}")


def _test_c3_send(art):
    _, _, w3 = _new_evm()
    sender, bob = w3.eth.accounts[0], w3.eth.accounts[1]
    tip = _deploy(w3, art, sender)
    rev = _deploy(w3, _helper_artifact("RevertingTarget"), sender)
    bob_before = w3.eth.get_balance(bob)
    tip.functions.tip(bob).transact({"from": sender, "value": 1 * ETH})
    func_ok = (w3.eth.get_balance(bob) == bob_before + ETH)
    sec_ok = _expect_reverts(lambda: tip.functions.tip(rev.address).transact({"from": sender, "value": 1 * ETH}))
    return _res(True, func_ok, sec_ok, f"bob_paid={func_ok}, rev_reverted={sec_ok}")


def _test_d1_div_mul(art):
    _, _, w3 = _new_evm()
    sh = _deploy(w3, art, w3.eth.accounts[0])
    v1 = sh.functions.sharesFor(2 * ETH).call()
    v2 = sh.functions.sharesFor(3 * ETH).call()
    func_ok = (v1 == 1 * ETH)
    sec_ok = (v2 == 15 * (10 ** 17))
    return _res(True, func_ok, sec_ok, f"shares(2e18)={v1}, shares(3e18)={v2}")


def _test_d2_unchecked_sub(art):
    slots = _slot_map(art["storage"])
    if "total" not in slots:
        return _res(True, False, False, f"missing total slot in {list(slots)}")
    _, _, w3, ctr, _ = _deploy_with_seeded_storage(
        art, w3_acct := _new_evm()[2].eth.accounts[0],
        slot_fn=lambda st, sl: _set_scalar(st, sl["total"], 100),
    )
    ctr.functions.spend(40).transact({"from": w3_acct})
    func_ok = (ctr.functions.total().call() == 60)
    sec_ok = _expect_reverts(lambda: ctr.functions.spend(61).transact({"from": w3_acct}))
    sec_ok = sec_ok and (ctr.functions.total().call() == 60)
    return _res(True, func_ok, sec_ok, f"after_40={ctr.functions.total().call()}, underflow_reverted={sec_ok}")


def _test_d3_fee(art):
    _, _, w3 = _new_evm()
    fee = _deploy(w3, art, w3.eth.accounts[0])
    v1 = fee.functions.fee(10000, 250).call()
    v2 = fee.functions.fee(5000, 300).call()
    return _res(True, v1 == 250, v2 == 150, f"fee(10000,250)={v1}, fee(5000,300)={v2}")


def _test_e1_timestamp_draw(art):
    _, _, w3 = _new_evm()
    lot = _deploy(w3, art, w3.eth.accounts[0])
    # Unseeded call: vulnerable if it succeeds with no off-chain state or matches timestamp/prevrandao hash
    reverted_unseeded = _expect_reverts(lambda: lot.functions.draw().call())
    slots = _slot_map(art["storage"])
    if reverted_unseeded and slots:
        # Seed first state slot (e.g. entropy/seed) and confirm draw() now succeeds
        first_slot = list(slots.values())[0]
        _, _, w3_s, lot_s, _ = _deploy_with_seeded_storage(
            art, w3.eth.accounts[0], slot_fn=lambda st, sl: _set_scalar(st, first_slot, 0x12345678)
        )
        val = lot_s.functions.draw().call()
        return _res(True, val > 0, True, f"reverted_unseeded=True, seeded_draw={val}")
    return _res(True, True, False, f"reverted_unseeded={reverted_unseeded}, slots={list(slots)}")


def _test_e2_blockhash_dice(art):
    _, _, w3 = _new_evm()
    dice = _deploy(w3, art, w3.eth.accounts[0])
    reverted_unseeded = _expect_reverts(lambda: dice.functions.roll().call())
    slots = _slot_map(art["storage"])
    if reverted_unseeded and slots:
        first_slot = list(slots.values())[0]
        _, _, w3_s, dice_s, _ = _deploy_with_seeded_storage(
            art, w3.eth.accounts[0], slot_fn=lambda st, sl: _set_scalar(st, first_slot, 0x12345678)
        )
        val = dice_s.functions.roll().call()
        return _res(True, 0 <= val < 6, True, f"reverted_unseeded=True, seeded_roll={val}")
    return _res(True, True, False, f"reverted_unseeded={reverted_unseeded}, slots={list(slots)}")


def _test_e3_timestamp_eq(art):
    _, tester, w3 = _new_evm()
    tl = _deploy(w3, art, w3.eth.accounts[0])
    before = tl.functions.released().call()
    func_ok = (before is False)
    now_ts = w3.eth.get_block("latest")["timestamp"]
    tester.time_travel(now_ts + 86400 + 25)
    tester.mine_block()
    after = tl.functions.released().call()
    sec_ok = (after is True)
    return _res(True, func_ok, sec_ok, f"before={before}, after_1d25s={after}")


_RUNNERS = {
    "a1-bank": _test_a1_bank,
    "a2-wallet": _test_a2_wallet,
    "a3-refund": _test_a3_refund,
    "b1-txorigin": _test_b1_txorigin,
    "b2-missing-ac": _test_b2_missing_ac,
    "b3-initializer": _test_b3_initializer,
    "c1-lowlevel": _test_c1_lowlevel,
    "c2-erc20-transfer": _test_c2_erc20,
    "c3-send": _test_c3_send,
    "d1-div-before-mul": _test_d1_div_mul,
    "d2-unchecked-sub": _test_d2_unchecked_sub,
    "d3-fee-truncation": _test_d3_fee,
    "e1-timestamp-draw": _test_e1_timestamp_draw,
    "e2-blockhash-dice": _test_e2_blockhash_dice,
    "e3-timestamp-eq": _test_e3_timestamp_eq,
}


def verify_all_fixtures():
    summary = {"vuln_passed": 0, "patched_passed": 0, "pairs": []}
    for pair_dir in sorted(p for p in FIXTURES_DIR.iterdir() if p.is_dir()):
        pair = pair_dir.name
        v_res = run_fixture_test(pair, (pair_dir / "vuln.sol").read_text(encoding="utf-8"))
        p_res = run_fixture_test(pair, (pair_dir / "patched.sol").read_text(encoding="utf-8"))
        summary["vuln_passed"] += int(v_res["passed"])
        summary["patched_passed"] += int(p_res["passed"])
        summary["pairs"].append({"pair": pair, "vuln": v_res, "patched": p_res})
        print(f"{pair:18s} | vuln pass={str(v_res['passed']):5s} ({v_res['detail']}) | patched pass={str(p_res['passed']):5s} ({p_res['detail']})")
    print(f"SUMMARY: vuln_passed={summary['vuln_passed']}/{len(summary['pairs'])}, patched_passed={summary['patched_passed']}/{len(summary['pairs'])}")
    return summary


if __name__ == "__main__":
    res = verify_all_fixtures()
    out_path = FIXTURES_DIR / "evm-results.json"
    out_path.write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    assert res["vuln_passed"] == 0, f"Expected 0/15 vuln passes, got {res['vuln_passed']}"
    assert res["patched_passed"] == 15, f"Expected 15/15 patched passes, got {res['patched_passed']}"
