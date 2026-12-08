"""Nearest-labelled-case retrieval: evidence cards for a triage verdict.

Corpus: 306 labelled triage precedents (gold-v2 60 / negatives 141 / labels-v2 119),
joined with their candidate slices from results/triage-v1/candidates.jsonl.
Retrieval: character-trigram cosine over the slice text, detector match as a tie-breaker.
The card is context, not a verdict for the uploaded contract - the caller must label it that way.
"""
import json
import math
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TRIAGE = ROOT / "results/triage-v1"
LABEL_FILES = ["gold-v2.jsonl", "negatives-labels.jsonl",
               "labels-v2-part1-labeled.jsonl", "labels-v2-part2-labeled.jsonl",
               "labels-v2-part3-labeled.jsonl"]
WORD = re.compile(r"[A-Za-z_][A-Za-z_0-9]*|\d+")


def _trigrams(text):
    words = WORD.findall(text.lower())
    stream = "".join(w + "|" for w in words)
    if len(stream) < 3:
        return Counter()
    return Counter(stream[i:i + 3] for i in range(len(stream) - 2))


def _cosine(a, b):
    if not a or not b:
        return 0.0
    common = set(a) & set(b)
    num = sum(a[k] * b[k] for k in common)
    if not num:
        return 0.0
    return num / math.sqrt(sum(v * v for v in a.values()) * sum(v * v for v in b.values()))


def load_corpus():
    cands = {}
    path = TRIAGE / "candidates.jsonl"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                cands[row["cid"]] = row
    corpus = []
    seen = set()
    for name in LABEL_FILES:
        path = TRIAGE / name
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            label = json.loads(line)
            cid = label.get("cid")
            if not cid or cid in seen or cid not in cands:
                continue
            seen.add(cid)
            cand = cands[cid]
            text = "\n".join(cand.get("slice") or [])
            corpus.append({
                "cid": cid,
                "text": text,
                "vectors": _trigrams(text),
                "detector": cand.get("detector"),
                "category": label.get("category") or cand.get("category"),
                "contract": cand.get("contract_id"),
                "lines": cand.get("lines"),
                "verdict": label.get("verdict"),
                "quote": (label.get("anchor_quote") or label.get("quote") or "").strip(),
                "note": (label.get("note") or label.get("clause") or "").strip(),
            })
    return corpus


_CORPUS = None


def corpus():
    global _CORPUS
    if _CORPUS is None:
        _CORPUS = load_corpus()
    return _CORPUS


def nearest(slice_text, detector=None, category=None, k=2, min_score=0.2):
    """Same-category labelled cases only: a neighbour from another vulnerability class is not evidence."""
    vec = _trigrams(slice_text or "")
    scored = []
    for case in corpus():
        if category and case["category"] != category:
            continue
        score = _cosine(vec, case["vectors"])
        if detector and case["detector"] == detector:
            score += 0.08
        if score >= min_score:
            scored.append((score, case))
    scored.sort(key=lambda pair: -pair[0])
    out = []
    for score, case in scored[:k]:
        out.append({
            "cid": case["cid"],
            "contract": case["contract"],
            "detector": case["detector"],
            "category": case["category"],
            "verdict": case["verdict"],
            "quote": case["quote"][:160],
            "note": case["note"][:200],
            "similarity": round(min(score, 0.999), 3),
        })
    return out

# --- knowledge cards: standard definition (SWC) + standard fix -----------------
# A card answers a different question than the precedent card: what is this class
# of bug in the standard taxonomy, and what is the accepted mitigation.

SWC = {
    "det:tx-origin": ("SWC-115", "Authorization through tx.origin",
        "Authorization compares tx.origin with a privileged address instead of msg.sender, so any contract the owner interacts with can relay the call.",
        "A phishing contract triggers the privileged action on the owner's behalf."),
    "det:arbitrary-send-eth": ("SWC-105", "Unprotected Ether Withdrawal",
        "A function that moves Ether has no effective authorization check on the caller.",
        "Anyone can drain the contract balance."),
    "det:arbitrary-send-erc20": ("SWC-105", "Unprotected token withdrawal",
        "A function that moves tokens has no effective authorization check on the caller.",
        "Anyone can transfer tokens the contract holds or is approved for."),
    "det:unchecked-lowlevel": ("SWC-104", "Unchecked Call Return Value",
        "The boolean returned by a low-level call is ignored, so a failed call is indistinguishable from a successful one.",
        "The contract continues with state that does not match reality."),
    "det:unchecked-send": ("SWC-104", "Unchecked Call Return Value",
        "The boolean returned by send is ignored, so a failed transfer looks successful.",
        "Balances are updated although no Ether moved."),
    "det:unchecked-transfer": ("SWC-104", "Unchecked token transfer",
        "The boolean returned by an ERC-20 transfer/transferFrom is ignored.",
        "The contract credits a deposit that never arrived (tokens that return false)."),
    "det:reentrancy-eth": ("SWC-107", "Reentrancy",
        "An external call happens before the contract updates its own state, so the callee can re-enter and act on the stale state.",
        "Repeated withdrawals drain the balance."),
    "det:reentrancy-no-eth": ("SWC-107", "Reentrancy",
        "A re-entrant call can observe or change state that is written after the external call.",
        "Accounting or accounting-adjacent state is corrupted across re-entry."),
    "det:reentrancy-unlimited-gas": ("SWC-107", "Reentrancy with forwarded gas",
        "The external call forwards all available gas. Note: this detector family also fires on .send/.transfer, which forward 2300 gas and therefore cannot re-enter.",
        "Only a call that forwards enough gas can actually re-enter."),
    "det:weak-prng": ("SWC-120", "Weak Sources of Randomness from Chain Attributes",
        "Randomness is derived from block variables (timestamp, blockhash, difficulty) that the block producer controls or can bias.",
        "The outcome is predictable, or grindable by the block producer."),
    "det:timestamp": ("SWC-116", "Block values as a proxy for time",
        "block.timestamp is used as a source of time or ordering that affects money or permissions.",
        "The block producer can nudge the outcome inside the tolerated drift."),
    "det:divide-before-multiply": ("SWC-101", "Integer division before multiplication",
        "Integer division truncates, and the truncated value is multiplied afterwards.",
        "The result loses precision the protocol may rely on (often rounds to zero)."),
    "det:incorrect-equality": ("SWC-132", "Unexpected Ether balance",
        "The contract compares address(this).balance with ==, which a forced send can break.",
        "The function becomes permanently unusable once the balance is forced."),
    "det:uninitialized-local": ("SWC-109", "Uninitialized storage pointer",
        "A storage pointer is declared without being initialised, so it points at slot 0.",
        "Writing through it corrupts unrelated state."),
    "det:controlled-delegatecall": ("SWC-112", "Delegatecall to untrusted callee",
        "delegatecall targets an address the caller can influence.",
        "The callee executes in this contract's storage and can rewrite anything."),
    "det:uncontrolled-delegatecall": ("SWC-112", "Delegatecall to untrusted callee",
        "The delegatecall target is not constrained to a trusted implementation.",
        "Storage can be rewritten by whoever controls the target."),
    "det:calls-loop": ("SWC-113", "DoS with failed call",
        "An external call inside a loop can fail and revert the whole batch.",
        "One failing participant blocks the loop for everyone."),
    "det:costly-loop": ("SWC-128", "DoS with block gas limit",
        "The loop cost grows with the number of participants and can exceed the block gas limit.",
        "The function becomes uncallable as the set grows."),
    "det:incorrect-shift": ("SWC-101", "Incorrect shift",
        "The shift operand order is reversed, so the value is scaled by the wrong factor.",
        "Amounts are off by orders of magnitude."),
    "det:incorrect-modifier": ("SWC-105", "Modifier without the guarded body",
        "A modifier does not execute the function body (missing underscore) or checks the wrong condition.",
        "The intended guard never runs."),
    "cat:access_control": ("SWC-105", "Unprotected privileged action",
        "A function that moves value or changes ownership can be reached without an effective authorization check.",
        "Anyone can drain balances or take over a privileged role."),
    "cat:reentrancy": ("SWC-107", "Reentrancy",
        "State is updated after an external call, so the callee can re-enter and act on stale state.",
        "Value or accounting is duplicated across re-entries."),
    "cat:time_manipulation": ("SWC-116", "Block values as a proxy for time",
        "block.timestamp or block.number decides money or permissions.",
        "The block producer can shift the outcome inside the tolerated drift."),
    "cat:unchecked_low_level_calls": ("SWC-104", "Unchecked Call Return Value",
        "The success flag of a low-level call is not checked.",
        "State changes although the call failed."),
    "cat:bad_randomness": ("SWC-120", "Weak Sources of Randomness",
        "Randomness comes from chain attributes the block producer controls.",
        "Outcome is predictable or grindable."),
    "cat:arithmetic": ("SWC-101", "Integer Overflow and Underflow",
        "Arithmetic is not bounded or checked (pre-0.8 code, or inside unchecked).",
        "Balances and counters wrap to extreme values."),
    "cat:denial_of_service": ("SWC-113", "DoS with failed call",
        "A call that can fail is required for the function to complete.",
        "One failing participant blocks the function for everyone."),
    "cat:front_running": ("SWC-114", "Transaction order dependence",
        "The outcome depends on the order transactions are mined in.",
        "A searcher inserts a transaction ahead of the victim and extracts the value."),
    "cat:short_addresses": ("-", "Short address attack (legacy)",
        "An argument whose length is not validated allows a malformed calldata tail.",
        "Off-by-one argument alignment; mostly a pre-0.5 ABI issue."),
}

NO_SWC = ("-", "No standard SWC entry",
          "Slither reported this detector without a mapped vulnerability class.", "")


def knowledge(detector, category):
    """Definition card (standard taxonomy) plus fix card (accepted mitigation)."""
    import triage_advice as ta
    entry = SWC.get("det:%s" % detector) or SWC.get("cat:%s" % category) or NO_SWC
    if detector in ta.DETECTOR_ADVICE:
        src = ta.DETECTOR_ADVICE[detector]
    elif category in ta.CATEGORY_ADVICE:
        src = ta.CATEGORY_ADVICE[category]
    else:
        src = ta.DEFAULT_ADVICE
    return {
        "definition": {"swc": entry[0], "title": entry[1], "text": entry[2], "consequence": entry[3]},
        "fix": {"why": src[0], "steps": list(src[1]), "effort": src[2]},
    }


def cards(detector, category, slice_text, k=2, min_score=0.2):
    """Three-part evidence bundle: taxonomy, labelled precedent, accepted fix."""
    out = knowledge(detector, category)
    out["precedents"] = nearest(slice_text, detector=None, category=category, k=k, min_score=min_score)
    return out
