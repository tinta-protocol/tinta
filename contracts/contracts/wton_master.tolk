tolk 1.5

import "common/opcodes"

// ============================================================
// Aegis TON-PQ: Minimal Immutable 1:1 wTON TEP-74 Master
//   - Wrap native TON 1:1 for wTON (mintAmount base units = nanoTON)
//   - Optional 1-click forward_payload into recipient wallet notification
//     (SUBOP_SUPPLY / SUBOP_DEPOSIT_COL / SUBOP_REPAY / SUBOP_LIQUIDATE)
//   - burn_notification unlocks exact 1:1 native TON to responseDestination
//     while strictly reserving remaining totalSupply + MIN_STORAGE_RESERVE
//   - NO SETCODE, NO admin drain, NO unbacked mint, NO prefunded sweep
// ============================================================

const WTON_INTERNAL_TRANSFER_GAS: coins = 40000000; // 0.04 TON sent master -> wallet
const WTON_WRAP_GAS_RESERVE: coins      = 50000000; // 0.05 TON explicit wrap gas/forward reserve
const WTON_BURN_FEE_RESERVE: coins      = 5000000;  // 0.005 TON outbound fee/action buffer

struct WtonMasterStorage {
    totalSupply: coins
    content: cell
    walletCode: cell
}

fun WtonMasterStorage.load(): WtonMasterStorage {
    return WtonMasterStorage.fromCell(contract.getData());
}

fun WtonMasterStorage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun calcWtonWalletAutoDeploy(
    owner: address,
    master: address,
    walletCode: cell,
    workchain: int8
): AutoDeployAddress {
    val initData = beginCell()
        .storeCoins(0)
        .storeAddress(owner)
        .storeAddress(master)
        .storeBool(false)
        .storeRef(walletCode)
        .endCell();
    return {
        workchain,
        stateInit: { code: walletCode, data: initData },
    };
}

fun onExternalMessage(inMsg: slice) {
    throw ERR_EXTERNAL_FORBIDDEN;
}

fun onBouncedMessage(in: InMessageBounced) {
    // Authenticated RichBounce recovery for a failed wrap mint: only the
    // deterministic recipient wallet may bounce, totalSupply is rolled back,
    // and the wrapper sender receives the native TON refund while preserving
    // remaining 1:1 backing + MIN_STORAGE_RESERVE.
    if (in.valueCoins < MIN_OP_GAS_BOUNCE) { return; }
    var bs = in.bouncedBody;
    if (bs.remainingBitsCount() < 32 + 8 + 32 || bs.remainingRefsCount() < 2) { return; }
    val tag = bs.preloadUint(32);
    if (tag != 0xfffffffe) { return; }
    var rb = bs;
    rb.loadUint(32);
    val originalBody = rb.loadRef();
    var origSlice = originalBody.beginParse();
    if (origSlice.remainingBitsCount() < 32 + 64) { return; }
    val origOp = origSlice.loadUint(32);
    if (origOp != OP_JETTON_INTERNAL_TRANSFER) { return; }
    val _queryId = origSlice.loadUint(64);

    // Parse mint amount (validated VarUInteger 16)
    if (origSlice.remainingBitsCount() < 4) { return; }
    val amtLen = origSlice.preloadUint(4) as int;
    if (origSlice.remainingBitsCount() < 4 + amtLen * 8) { return; }
    origSlice.skipBits(4);
    val amount = amtLen == 0 ? 0 : origSlice.loadUint(amtLen * 8) as int;
    if (amount <= 0) { return; }

    // Parse original wrapper sender (std::addr) used as refund destination
    if (origSlice.remainingBitsCount() < 267 || origSlice.preloadUint(3) != 4) { return; }
    val wrapperSender = origSlice.loadAddress();
    // Parse response destination (master always stores a non-null std address)
    if (origSlice.remainingBitsCount() < 267 || origSlice.preloadUint(3) != 4) { return; }
    val _responseDest = origSlice.loadAddress();
    // Parse forward_ton_amount (validated coins)
    if (origSlice.remainingBitsCount() < 4) { return; }
    val fwdLen = origSlice.preloadUint(4) as int;
    if (origSlice.remainingBitsCount() < 4 + fwdLen * 8) { return; }
    origSlice.skipBits(4);
    if (fwdLen > 0) { val _fwdAmount = origSlice.loadUint(fwdLen * 8); }
    // Skip the forward payload Either bit/ref
    if (origSlice.remainingBitsCount() < 1) { return; }
    val hasPayload = origSlice.loadBool();
    if (hasPayload) {
        if (origSlice.remainingRefsCount() < 1) { return; }
        val _payloadRef = origSlice.loadRef();
    }
    // Recipient wallet owner is appended as a trailing ref by OP_WTON_WRAP;
    // fall back to wrapperSender for legacy/standard direct-wrap bodies.
    var recipientAddr = wrapperSender;
    if (origSlice.remainingRefsCount() >= 1) {
        var recSlice = origSlice.loadRef().beginParse();
        if (recSlice.remainingBitsCount() < 267 || recSlice.preloadUint(3) != 4) { return; }
        recipientAddr = recSlice.loadAddress();
    }

    var st = WtonMasterStorage.load();
    val (myWc, _) = parseStdAddress(contract.getAddress());
    val expectedWallet = calcWtonWalletAutoDeploy(
        recipientAddr, contract.getAddress(), st.walletCode, myWc
    ).calculateAddress();
    if (in.senderAddress != expectedWallet) { return; }
    if (amount > (st.totalSupply as int)) { return; }

    val newTotal = ((st.totalSupply as int) - amount) as coins;
    st.totalSupply = newTotal;
    st.save();

    val required = (newTotal as int) + (MIN_STORAGE_RESERVE as int);
    val bal = contract.getOriginalBalance() as int;
    if (bal > required) {
        reserveToncoinsOnBalance(required as coins, RESERVE_MODE_EXACT_AMOUNT);
        val feeMargin = WTON_BURN_FEE_RESERVE as int;
        val avail = bal - required - feeMargin;
        var refundAmt = amount;
        if (avail < refundAmt) { refundAmt = avail > 0 ? avail : 0; }
        if (refundAmt > 0) {
            val refundMsg = createMessage({
                bounce: BounceMode.NoBounce,
                value: refundAmt as coins,
                dest: wrapperSender,
                body: beginCell().endCell(),
            });
            refundMsg.send(SEND_MODE_PAY_FEES_SEPARATELY);
        }
    }
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty()) {
        return; // Allow plain TON funding top-ups (storage reserve)
    }
    if (body.remainingBitsCount() < 32) {
        return;
    }
    val op = body.loadUint(32);

    // R-1: reject unknown opcodes + enforce calibrated ingress floors BEFORE Storage.load().
    if (op == OP_WTON_WRAP) {
        assert(in.valueCoins >= MIN_OP_GAS_WTON_WRAP) throw ERR_INSUFFICIENT_GAS;
    } else if (op == OP_JETTON_BURN_NOTIFICATION) {
        assert(in.valueCoins >= MIN_OP_GAS_WTON_BURN_NOTIFY) throw ERR_INSUFFICIENT_GAS;
    } else {
        throw 0xffff;
    }

    if (op == OP_WTON_WRAP) {
        val queryId = body.loadUint(64) as uint64;
        val recipient = body.loadAddress();
        val mintAmount = body.loadCoins();
        val forwardTonAmount = body.loadCoins();
        val hasFwdPayload = body.loadBool();
        val fwdPayload: cell? = hasFwdPayload ? body.loadRef() : null;
        body.assertEnd();

        assert((mintAmount as int) > 0) throw ERR_ZERO_AMOUNT;
        // Explicit reserve: value must cover minted backing + forwarded notification value + gas reserve.
        assert(
            (in.valueCoins as int) >= (mintAmount as int) + (forwardTonAmount as int) + (WTON_WRAP_GAS_RESERVE as int)
        ) throw ERR_INSUFFICIENT_GAS;
        // Bound forward payload size/depth so outbound forward/storage fees stay
        // within the explicit wrap gas margin and cannot erode 1:1 backing.
        if (fwdPayload != null) {
            val (_, _, _, szOk) = fwdPayload!.calculateSize(8);
            assert(szOk) throw ERR_INVALID_PARAM;
            assert(fwdPayload!.depth() <= 3) throw ERR_INVALID_PARAM;
        }

        var st = WtonMasterStorage.load();
        val newTotal = ((st.totalSupply as int) + (mintAmount as int)) as coins;
        val origBal = contract.getOriginalBalance() as int;
        val inVal = in.valueCoins as int;
        val preBal = origBal > inVal ? (origBal - inVal) : 0;
        val requiredBacking = (newTotal as int) + (MIN_STORAGE_RESERVE as int);
        // Preserve BOTH prior prefunded balance AND the exact 1:1 mintAmount backing,
        // even when preBal > oldTotal + MIN_STORAGE_RESERVE (prefunded surplus).
        val reserveAmt = max(preBal + (mintAmount as int), requiredBacking);
        val outValue = ((forwardTonAmount as int) + (WTON_INTERNAL_TRANSFER_GAS as int)) as coins;
        // Explicit wrap gas reserve above WTON_INTERNAL_TRANSFER_GAS must cover master
        // compute + action/forward fees without touching reserveAmt.
        val feeMargin = (WTON_WRAP_GAS_RESERVE as int) - (WTON_INTERNAL_TRANSFER_GAS as int);
        assert(origBal >= reserveAmt + (outValue as int) + feeMargin) throw ERR_INSUFFICIENT_GAS;
        st.totalSupply = newTotal;
        st.save();
        reserveToncoinsOnBalance(reserveAmt as coins, RESERVE_MODE_EXACT_AMOUNT);

        val (myWc, _) = parseStdAddress(contract.getAddress());
        val toWallet = calcWtonWalletAutoDeploy(recipient, contract.getAddress(), st.walletCode, myWc);

        var intBody = beginCell()
            .storeUint(OP_JETTON_INTERNAL_TRANSFER, 32)
            .storeUint(queryId, 64)
            .storeCoins(mintAmount)
            .storeAddress(in.senderAddress)
            .storeAddressOpt(in.senderAddress)
            .storeCoins(forwardTonAmount);
        // H-1: ALWAYS write Either.right (1 ref cell) before appending the trailing
        // recipient metadata ref, so an empty forward payload never leaks the
        // recipient ref into OP_JETTON_TRANSFER_NOTIFICATION.
        val payloadCell = fwdPayload != null ? fwdPayload! : beginCell().endCell();
        intBody = intBody.storeBool(true).storeRef(payloadCell);
        // Trailing ref binds the recipient wallet owner for authenticated bounce recovery.
        intBody = intBody.storeRef(beginCell().storeAddress(recipient).endCell());

        val mintMsg = createMessage({
            bounce: BounceMode.RichBounce,
            value: outValue,
            dest: toWallet,
            body: intBody.endCell(),
        });
        mintMsg.send(SEND_MODE_PAY_FEES_SEPARATELY);

        // Refund any remaining wrap excess (over preserved prefund/backing and the
        // native mint transfer) to the wrapper sender via standard TEP-74
        // OP_JETTON_EXCESSES. RAWRESERVE protects reserveAmt from this mode-128 sweep.
        val excessMsg = createMessage({
            bounce: BounceMode.NoBounce,
            value: 0,
            dest: in.senderAddress,
            body: beginCell()
                .storeUint(OP_JETTON_EXCESSES, 32)
                .storeUint(queryId, 64)
                .endCell(),
        });
        excessMsg.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
        return;
    }

    if (op == OP_JETTON_BURN_NOTIFICATION) {
        val queryId = body.loadUint(64) as uint64;
        val amount = body.loadCoins() as int;
        val senderAddr = body.loadAddress();
        val responseDest = body.loadAddress();
        if (body.remainingBitsCount() > 0) {
            // Ignore any optional custom payload if present
            val _rest = body;
        }

        assert(amount > 0) throw ERR_ZERO_AMOUNT;
        var st = WtonMasterStorage.load();
        assert(amount <= (st.totalSupply as int)) throw ERR_INVALID_PARAM;

        // Strict canonical wallet authentication: sender must be deterministic wTON wallet for senderAddr.
        val (myWc, _) = parseStdAddress(contract.getAddress());
        val expectedWallet = calcWtonWalletAutoDeploy(senderAddr, contract.getAddress(), st.walletCode, myWc).calculateAddress();
        assert(in.senderAddress == expectedWallet) throw ERR_UNAUTHORIZED;

        val newTotal = ((st.totalSupply as int) - amount) as coins;
        st.totalSupply = newTotal;
        st.save();

        // Strictly protect remaining 1:1 backing + storage reserve AND preserve prior prefund.
        val requiredBacking = (newTotal as int) + (MIN_STORAGE_RESERVE as int);
        val bal = contract.getOriginalBalance() as int;
        val inVal = in.valueCoins as int;
        assert(bal >= requiredBacking + amount) throw ERR_INSUFFICIENT_LIQUIDITY;
        val preBal = bal > inVal ? (bal - inVal) : 0;
        val preBalAfterUnlock = preBal > amount ? (preBal - amount) : 0;
        val reserveAmt = max(preBalAfterUnlock, requiredBacking);
        reserveToncoinsOnBalance(reserveAmt as coins, RESERVE_MODE_EXACT_AMOUNT);

        val unlockMsg = createMessage({
            bounce: BounceMode.NoBounce,
            value: amount as coins,
            dest: responseDest,
            body: beginCell().endCell(),
        });
        // Keep exact delivery when fee headroom exists; otherwise deduct the fee
        // from the unlocked value so backing + prefund + MIN_STORAGE_RESERVE still hold.
        if (bal >= reserveAmt + amount + (WTON_BURN_FEE_RESERVE as int)) {
            unlockMsg.send(SEND_MODE_PAY_FEES_SEPARATELY);
            val excessesMsg = createMessage({
                bounce: BounceMode.NoBounce,
                value: 0,
                dest: responseDest,
                body: beginCell()
                    .storeUint(OP_JETTON_EXCESSES, 32)
                    .storeUint(queryId, 64)
                    .endCell(),
            });
            excessesMsg.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
        } else {
            unlockMsg.send(0);
        }
        return;
    }

    throw 0xffff;
}

get fun get_wallet_address(owner: address): address {
    val st = WtonMasterStorage.load();
    val (myWc, _) = parseStdAddress(contract.getAddress());
    return calcWtonWalletAutoDeploy(owner, contract.getAddress(), st.walletCode, myWc).calculateAddress();
}

get fun get_jetton_data(): (coins, int, any_address, cell, cell) {
    val st = WtonMasterStorage.load();
    return (st.totalSupply, -1, createAddressNone(), st.content, st.walletCode);
}

get fun get_wton_master_data(): (coins, cell, cell) {
    val st = WtonMasterStorage.load();
    return (st.totalSupply, st.content, st.walletCode);
}

get fun get_wton_constants(): (coins, coins, coins) {
    return (WTON_INTERNAL_TRANSFER_GAS, WTON_WRAP_GAS_RESERVE, MIN_STORAGE_RESERVE);
}
