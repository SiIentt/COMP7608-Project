"""Structural fix advice per Slither category, combined with the model's verdict."""
import triage_flow

CATEGORY_ADVICE = {
    "reentrancy": (
        "External call happens before the contract's own state is updated, so the callee can re-enter.",
        ["Update balances/ownership before the external call (checks-effects-interactions).",
         "Prefer transfer()/send() with 2300 gas, or a pull-payment pattern.",
         "Add a reentrancy guard (nonReentrant) on the function that makes the call."],
        "medium"),
    "access_control": (
        "A privileged action is reachable without proving the caller is authorised.",
        ["Gate the function with onlyOwner or require(msg.sender == <trusted role>).",
         "Replace tx.origin with msg.sender for authorisation checks.",
         "Move the privileged logic behind a role check or a timelocked multisig."],
        "low"),
    "time_manipulation": (
        "Funds or permissions depend on a timestamp comparison a miner can nudge within a small window.",
        ["Replace exact equality on now/block.timestamp with a range (>= / <=).",
         "Avoid timestamp-driven payouts; use block.number or an oracle-sourced time.",
         "Widen the tolerance so a ~15 second shift cannot change the outcome."],
        "low"),
    "unchecked_low_level_calls": (
        "The return value of a low-level call/send is discarded, so a failed transfer is treated as success.",
        ["Check the returned bool: require(addr.call.value(v)(data)) or require(addr.send(v)).",
         "Use Address.functionCall or SafeERC20 helpers, which revert on failure.",
         "Do not credit balances before the call's success is confirmed."],
        "low"),
    "bad_randomness": (
        "Randomness is derived from a value the block producer controls, so the draw is predictable.",
        ["Use a verifiable randomness source (Chainlink VRF) for value-bearing draws.",
         "Or commit-reveal with a secret committed before the block is mined.",
         "Never seed outcomes with block.timestamp, blockhash or block.difficulty."],
        "high"),
    "arithmetic": (
        "Arithmetic on a user-controlled value can wrap around unless checked.",
        ["Compile with Solidity 0.8+ (checked arithmetic) or use SafeMath/add512 checks.",
         "Audit every unchecked { } block for the same operation.",
         "Bound the accumulator (cap, require(value <= max - total)) before adding."],
        "low"),
}

DETECTOR_ADVICE = {
    "divide-before-multiply": (
        "Integer division truncates, so multiplying afterwards loses precision the protocol may rely on.",
        ["Multiply before dividing, or keep the intermediate in higher precision.",
         "Scale the numerator (e.g. * 1e18) before the division and document the rounding.",
         "Check the rounding direction on both sides of the boundary (0 and max)."],
        "low"),
    "incorrect-equality": (
        "The contract compares a balance with ==, which can be locked by a forced send.",
        ["Compare with >= / > instead of == where a forced balance can shift the value.",
         "Track internal accounting instead of address(this).balance."],
        "low"),
    "unguarded-arithmetic": (
        "Pre-0.8 native arithmetic wraps silently on overflow or underflow without SafeMath.",
        ["Upgrade to Solidity >=0.8 or wrap arithmetic with OpenZeppelin SafeMath (.add/.sub/.mul).",
         "Add explicit pre-condition bounds such as require(a >= b) before subtracting.",
         "Remove tautological checks like require(a - b >= 0) on unsigned types."],
        "low"),
    "unchecked-block-arithmetic": (
        "Arithmetic inside unchecked { } explicitly bypasses Solidity 0.8+ overflow/underflow checks.",
        ["Move user-controlled or balance-affecting arithmetic out of unchecked { }.",
         "If unchecked is kept for gas, prove and assert upper/lower bounds beforehand.",
         "Audit every variable mutated inside the block for wraparound paths."],
        "low"),
    "possible-div-by-zero": (
        "Division or modulo uses a runtime divisor without an explicit non-zero guard in this function.",
        ["Require the divisor to be positive before dividing: require(divisor > 0).",
         "Check upstream setters so protocol divisors cannot be initialized or reset to zero.",
         "Decide whether a zero divisor should revert or return 0 explicitly."],
        "low"),
    "narrowing-cast": (
        "Casting a wider integer to a narrower integer type silently truncates high bits.",
        ["Use OpenZeppelin SafeCast (e.g., SafeCast.toUint128(x)) instead of raw downcasts.",
         "Or require(x <= type(uintN).max) immediately before the narrowing conversion.",
         "Verify whether the arithmetic result can exceed the smaller bit-width."],
        "low"),
}

DEFAULT_ADVICE = (
    "The alert points at a construct this category usually flags; judge it together with the excerpt.",
    ["Read the flagged line and the three lines after it.",
     "Confirm the state the alert depends on is actually reachable from a public entry point.",
     "If reachable, apply the standard mitigation for this detector before shipping."],
    "medium")

CATEGORY_ZH = {
    "reentrancy": (
        "外部调用发生在合约自身状态更新之前，被调用方可以重入。",
        ["先更新余额/所有权，再做外部调用（检查-生效-交互）。",
         "优先用 2300 gas 的 transfer()/send()，或改为拉取式付款。",
         "在发起外部调用的函数上加 nonReentrant 重入锁。"],
        "medium"),
    "access_control": (
        "特权操作没有证明调用者已获授权即可触达。",
        ["给函数加 onlyOwner，或 require(msg.sender == <可信角色>)。",
         "把授权判断里的 tx.origin 换成 msg.sender。",
         "把特权逻辑放到角色检查或带时间锁的多签之后。"],
        "low"),
    "time_manipulation": (
        "资金或权限依赖时间戳比较，矿工可在小窗口内推动该值。",
        ["把 now/block.timestamp 的精确相等改成区间比较（>= / <=）。",
         "避免用时间戳触发付款；改用 block.number 或预言机时间。",
         "放宽容差，使约 15 秒的偏移无法改变结果。"],
        "low"),
    "unchecked_low_level_calls": (
        "低级调用/send 的返回值被丢弃，转账失败会被当成成功。",
        ["检查返回的 bool：require(addr.call.value(v)(data)) 或 require(addr.send(v))。",
         "改用 Address.functionCall 或 SafeERC20，失败即 revert。",
         "在确认调用成功之前不要先记账余额。"],
        "low"),
    "bad_randomness": (
        "随机数取自区块生产者可控的值，抽签结果可预测。",
        ["涉及价值的抽签用可验证随机源（Chainlink VRF）。",
         "或用先承诺后揭示：挖矿前提交秘密值。",
         "不要用 block.timestamp、blockhash、block.difficulty 决定结果。"],
        "high"),
    "arithmetic": (
        "对用户可控值的算术没有检查就可能回绕。",
        ["用 Solidity 0.8+（检查算术）或 SafeMath/add512。",
         "逐个审计 unchecked { } 块里的同类运算。",
         "累加前先设上限：require(value <= max - total)。"],
        "low"),
}

DETECTOR_ZH = {
    "divide-before-multiply": (
        "整数除法会截断，之后再乘会丢失协议依赖的精度。",
        ["先乘后除，或用更高精度保留中间值。",
         "除法前放大分子（如 * 1e18），并写清舍入方向。",
         "在边界（0 与最大值）两侧检查舍入方向。"],
        "low"),
    "incorrect-equality": (
        "合约用 == 比较余额，可被强制转入打破而锁死。",
        ["在强制余额会改变结果处用 >= / > 代替 ==。",
         "用内部记账代替 address(this).balance。"],
        "low"),
    "unguarded-arithmetic": (
        "0.8 之前原生算术在未接入 SafeMath 时发生上溢/下溢会静默回绕。",
        ["升级到 Solidity >=0.8，或改用 SafeMath（.add/.sub/.mul）。",
         "减法前加显式前置校验（如 require(a >= b)）。",
         "删除无符号类型的恒真校验（如 require(a - b >= 0)）。"],
        "low"),
    "unchecked-block-arithmetic": (
        "unchecked { } 块内显式关闭了 Solidity 0.8+ 溢出/下溢检查。",
        ["把受用户控制或涉及账本余额的算术移出 unchecked { }。",
         "若为省 gas 保留，需在块前证明并 require 上下界。",
         "复核块内被修改变量的回绕可达性。"],
        "low"),
    "possible-div-by-zero": (
        "除法或取模使用运行时除数，且当前函数内未见非零校验。",
        ["除法前显式校验 require(divisor > 0)。",
         "检查上游配置入口，确保除数不会被初始化或清零。",
         "明确除数为 0 时应 revert 还是安全返回 0。"],
        "low"),
    "narrowing-cast": (
        "把宽整数强转为窄整数类型会在溢出时静默截断高位比特。",
        ["改用 OpenZeppelin SafeCast（如 SafeCast.toUint128(x)）。",
         "或在强转前先校验 require(x <= type(uintN).max)。",
         "核对上游计算结果是否可能超出目标位宽。"],
        "low"),
}

DEFAULT_ZH = (
    "该告警指向此类别常报的构造，需要结合摘录一起判断。",
    ["读一下告警行与其后三行。",
     "确认告警依赖的状态确实能从公开入口触达。",
     "若可触达，上线前套用该检测器的标准缓解措施。"],
    "medium")

DISMISS_ZH = [
    "自己核对告警行：模型在摘录里没有找到支撑该告警的构造。",
    "若你同意，关闭这条告警；若构造在切片之外，扩大上下文重跑。",
]

UNJUDGED_ZH = [
    "自己读一下告警行与所属函数；还没有任何环节审过这条告警。",
    "确认工具点名的构造能否从公开入口触达。",
    "推理主机可用后重跑审查，让模型给出证据行。",
]

UNJUDGED_WHY_ZH = ("模型层没有判定这条告警，因此它属于「未审查」而不是「已排除」："
                   "工具声称存在 %s 类问题，此处既未证实也未否定。")

LABEL_ZH = {"confirmed": "建议修复", "likely": "需更多上下文", "insufficient": "证据不足，待复核"}


def _i18n(en, zh):
    return {"en": en, "zh": zh}

WORTH = {"confirmed": True, "likely": True, "insufficient": False}


DISMISS_STEPS = [
    "Check the flagged lines yourself: the model found no supporting construct inside the excerpt.",
    "If you agree, dismiss the alert; if the construct sits outside the slice, re-run with more context.",
]

DISMISS_FLOW_EN = [
    "Where the money goes is decided outside the slice, so read the provenance line named above.",
    "If that line really fixes or guards the recipient, the tool's \"arbitrary recipient\" claim does not hold: "
    "dismiss the alert and note the provenance line as the reason.",
]

DISMISS_FLOW_ZH = [
    "收款人的来源不在告警切片里，先读上面点名的那一行。",
    "若那一行确实把收款人固定住或加了权限校验，工具的「任意收款人」说法就不成立："
    "关掉这条告警，并把该行记为理由。",
]


# Steps differ by what the evidence card actually shows; the recipient wording does not fit a
# reentrancy ordering, a timestamp or a loop-bound card.
DISMISS_BY_KIND = {
    "recipient_provenance": (
        ["Where the money goes is decided outside the slice, so read the provenance line named above.",
         "If that line really fixes or guards the recipient, the tool's \"arbitrary recipient\" claim does "
         "not hold: dismiss the alert and note the provenance line as the reason."],
        ["收款人的来源不在告警切片里，先读上面点名的那一行。",
         "若那一行确实把收款人固定住或加了权限校验，工具的「任意收款人」说法就不成立：关掉这条告警，并把该行记为理由。"],
    ),
    "origin_check": (
        ["Read the line the card points at: is tx.origin compared with msg.sender, or with an address the contract stores?",
         "Comparing it with msg.sender is the recommended way to reject contract callers, so dismiss the alert; comparing it with a stored owner means a contract can act on the owner's behalf, so keep it open."],
        ["先读卡片点名的行：tx.origin 是与 msg.sender 比较，还是与合约里保存的地址比较？",
         "与 msg.sender 比较是拒绝合约调用者的推荐写法，可以关掉；与保存的所有者地址比较，意味着合约能替所有者发起调用，应保留。"],
    ),
    "reentrancy_order": (
        ["Read the guard line and the write lines named above before the call.",
         "If a live mutex guards the function, or the state the call depends on is already updated before it, "
         "dismiss the alert and cite that line."],
        ["先读上面点名的守卫行与调用前的写入行。",
         "若本函数有真正生效的互斥量，或调用依赖的状态在调用前就已更新，就关掉这条告警并把这些行记为理由。"],
    ),
    "return_check": (
        ["Read the call line and, if shown, the line that consumes its return value.",
         "If the bool is checked (inline, or stored and tested later), dismiss the alert."],
        ["先读调用行，以及（若显示）使用返回值的那一行。",
         "若 bool 被检查过（同一行，或先保存后判断），关掉这条告警。"],
    ),
    "timestamp_use": (
        ["Read the comparison line: is block.timestamp a deadline or staleness bound, or does it feed a value?",
         "A pure ordering against a stored or parameterised bound cannot be steered by a miner, so dismiss the "
         "alert; keep it open only if the clock decides an amount, a winner or a random seed."],
        ["读那一行比较：block.timestamp 是期限/陈旧性上界，还是参与了取值？",
         "仅与存储值或参数比较的是先后顺序，矿工无法左右，可以关掉；只有当秒数决定金额、中奖者或随机种子时才保留。"],
    ),
    "token_return_flow": (
        ["Read the token call line and, if shown, the balance or return-value check that follows it.",
         "If the outcome is verified by a balance delta or by the returned bool, a false return cannot pass "
         "unnoticed, so dismiss the alert.",
         "If neither is shown, keep it open: whether a failure can pass silently depends on the token."],
        ["先读代币调用行，以及（若显示）其后的余额校验或返回值检查。",
         "若结果由余额变化或返回值确认，返回 false 不会被忽略，可以关掉这条告警。",
         "若两者都没有，先保留：失败会不会被吞掉取决于代币实现。"],
    ),
    "division_precision": (
        ["Read the divisor: a literal or a declared constant is a scale factor, and assembly div() is explicit "
         "integer division with the rounding written out around it.",
         "Neither loses fractional precision, so the tool's divide-before-multiply reading does not apply; dismiss "
         "the alert. Keep it open only when the divisor is runtime data and the quotient is multiplied again."],
        ["先读除数：字面量或已声明的常量是缩放因子，assembly 里的 div() 是显式整数除法，取整方式就写在周围。",
         "这两种都不会丢小数精度，工具的「先除后乘」不成立，可以关掉；只有当除数是运行时数据且商又被乘时保留。"],
    ),
    "loop_call": (
        ["Read the loop header and decide whether the caller controls the number of iterations.",
         "A loop that is absent or bounded by a literal constant cannot be stretched to burn the gas it is "
         "given, so dismiss the alert."],
        ["读循环上界，判断调用者能否决定迭代次数。",
         "不在循环里、或以字面常量为上界的循环无法被拉长烧完给定 gas，可以关掉这条告警。"],
    ),
    "arithmetic_safety": (
        ["Read the Solidity pragma and enclosing guard lines reported above.",
         "Checked Solidity >=0.8 arithmetic outside unchecked { }, SafeMath calls, and bounded preconditions revert safely, so dismiss the alert."],
        ["先读上面标注的 Solidity pragma 版本、是否在 unchecked 块与前置边界行。",
         "在 >=0.8 正常检查域、SafeMath 调用或已存在前置守卫的情况下，算术不会静默回绕或除零，可以关掉这条告警。"],
    ),
}
DISMISS_MISSING_EN = [
    "The provenance of the recipient is not in the scanned files (base contract or another file).",
    "Open the whole project and look for the assignment; until then keep this alert open rather than dismissed.",
]

DISMISS_MISSING_ZH = [
    "收款人的来源不在已扫描的文件里（可能在基类合约或另一个文件）。",
    "打开整个工程找赋值点；在那之前把这条告警保持开启，而不是当成已排除。",
]


UNJUDGED_STEPS = [
    "Read the flagged lines and the enclosing function yourself; nothing has vetted this alert yet.",
    "Check whether the construct the tool names is reachable from a public entry point.",
    "Re-run the review once the inference host is reachable, so the model can judge it with an evidence line.",
]

LABEL = {"confirmed": "worth fixing", "likely": "needs context",
         "insufficient": "insufficient evidence - needs review"}


def advice_for(detector, category, verdict, reason, lines, flow=None):
    rationale, steps, effort = DETECTOR_ADVICE.get(detector) or CATEGORY_ADVICE.get(category, DEFAULT_ADVICE)
    zh_rationale, zh_steps, _ = DETECTOR_ZH.get(detector) or CATEGORY_ZH.get(category, DEFAULT_ZH)
    if verdict not in WORTH:
        en = {
            "label": "unreviewed",
            "why": "The model layer did not judge this alert, so it is unreviewed rather than dismissed: "
                   "the tool claims %s %s problem and nothing here confirms or rejects it."
                   % ("an" if category[:1] in "aeiou" else "a", category),
            "how": UNJUDGED_STEPS,
        }
        return {
            "worth_fixing": False,
            "label": en["label"],
            "confidence_in_advice": "none",
            "why": en["why"],
            "how": en["how"],
            "effort": "medium",
            "anchor_lines": lines,
            "model_reason": "",
            "i18n": _i18n(en, {"label": "未审查", "why": UNJUDGED_WHY_ZH % category, "how": UNJUDGED_ZH}),
        }
    worth = WORTH[verdict]
    en_steps, zh_en_steps = steps, zh_steps
    if verdict == "insufficient":
        en_steps, zh_en_steps = DISMISS_STEPS, DISMISS_ZH
        effort = "low"
    if verdict == "insufficient":
        en_why = "Model found no support for this alert in the excerpt; treat it as a likely false positive."
        zh_why = "模型在摘录里没有找到支撑这条告警的证据，按疑似误报处理。"
        hint = (flow or {}).get("hint")
        if hint == "contradicts":
            pair = DISMISS_BY_KIND.get(flow.get("kind")) or (DISMISS_FLOW_EN, DISMISS_FLOW_ZH)
            en_steps, zh_en_steps = pair[0], pair[1]
            en_why = "Evidence read from the whole file contradicts the tool's claim: " + flow["summary"]
            zh_why = "确定性检查否定了工具的说法：" + triage_flow.summary_zh(flow)
        elif flow and flow.get("missing"):
            en_steps, zh_en_steps = DISMISS_MISSING_EN, DISMISS_MISSING_ZH
            en_why = "Neither the model nor the provenance check could settle this: " + flow["summary"]
            zh_why = "模型与证据检查都没能确定这件事：" + triage_flow.summary_zh(flow)
    elif verdict == "likely":
        en_why = rationale + " Reachability is not settled by the excerpt alone."
        zh_why = zh_rationale + "仅凭摘录无法确定可达性。"
    else:
        en_why, zh_why = rationale, zh_rationale
    en = {"label": LABEL[verdict], "why": en_why, "how": en_steps}
    return {
        "worth_fixing": worth,
        "label": en["label"],
        "confidence_in_advice": "high" if verdict == "confirmed" else ("medium" if verdict == "likely" else "low"),
        "why": en_why,
        "how": en_steps,
        "effort": effort,
        "anchor_lines": lines,
        "model_reason": (reason or "").strip(),
        "i18n": _i18n(en, {"label": LABEL_ZH[verdict], "why": zh_why, "how": zh_en_steps}),
    }
