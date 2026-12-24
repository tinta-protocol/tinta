tolk 1.5

import "common/opcodes"

// ============================================================
// Aegis TON-PQ: Minimal Immutable 1:1 wTON TEP-74 Wallet
// Standard TEP-74 StateInit data layout (layout = 0):
//   balance: coins = 0, owner: address, master: address, ref walletCode
// NO SETCODE, NO admin drain, NO minting authority.
// ============================================================

const MIN_TONS_FOR_STORAGE: coins = 10000000; // 0.01 TON
const GAS_CONSUMPTION: coins      = 15000000; // 0.015 TON

struct WtonWalletStorage {
    balance: coins
    owner: address
    master: address
    silentBounceMode: bool
    walletCode: cell
}

fun WtonWalletStorage.load(): WtonWalletStorage {
    return WtonWalletStorage.fromCell(contract.getData());
}

fun WtonWalletStorage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun calcWtonWalletAutoDeploy(
    owner: address,
    master: address,
    walletCode: cell,
    workchain: int8
): AutoDeployAddress {
    val initData = WtonWalletStorage {
        balance: 0,
        owner,
        master,
        silentBounceMode: false,
        walletCode,
    }.toCell();
    return {
        workchain,
        stateInit: { code: walletCode, data: initData },
    };
}

@inline
fun storeEitherForwardPayload(mutate b: builder, fwdSlice: slice) {
    if (fwdSlice.isEmpty()) {
        b.storeBool(false);
        return;
    }
    var tmp = fwdSlice;
    val isRef = tmp.loadBool();
    if (isRef) {
        b.storeBool(true);
        b.storeRef(tmp.loadRef());
        return;
    }
    if (tmp.remainingBitsCount() <= 120 && tmp.remainingRefsCount() <= 2) {
        b.storeBool(false);
        b.storeSlice(tmp);
    } else {
        b.storeBool(true);
        b.storeRef(beginCell().storeSlice(tmp).endCell());
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    var bs = in.bouncedBody;
    if (bs.remainingBitsCount() < 32) { return; }
    val tag = bs.preloadUint(32);
    var origSlice = bs;
    if (tag == 0xfffffffe) {
        // RichBounce (used for burn notifications): guard minimal header and
        // unwrap the original body cell.
        if (bs.remainingBitsCount() < 32 + 8 + 32 || bs.remainingRefsCount() < 2) { return; }
        var rb = bs;
        rb.loadUint(32);
        val originalBody = rb.loadRef();
        origSlice = originalBody.beginParse();
    } else {
        origSlice.skipBouncedPrefix();
    }
    if (origSlice.remainingBitsCount() < 32) { return; }
    val op = origSlice.loadUint(32);
    if (op == OP_JETTON_INTERNAL_TRANSFER) {
        if (origSlice.remainingBitsCount() < 64 + 4) { return; }
        val _queryId = origSlice.loadUint(64);
        val amount = origSlice.loadCoins();
        var st = WtonWalletStorage.load();
        st.balance += amount;
        st.save();
        return;
    }
    if (op == OP_JETTON_BURN_NOTIFICATION) {
        var st = WtonWalletStorage.load();
        // Only the master may bounce a failed burn notification back to this wallet.
        if (in.senderAddress != st.master) { return; }
        if (origSlice.remainingBitsCount() < 64 + 4) { return; }
        val _queryId = origSlice.loadUint(64);
        // Safe VarUInteger 16 amount parse (never throw on malformed bounce body).
        if (origSlice.remainingBitsCount() < 4) { return; }
        val amtLen = origSlice.preloadUint(4) as int;
        if (origSlice.remainingBitsCount() < 4 + amtLen * 8) { return; }
        origSlice.skipBits(4);
        val amount = amtLen == 0 ? 0 : origSlice.loadUint(amtLen * 8) as int;
        if (amount <= 0) { return; }
        // Original notification must have been emitted for this wallet's owner.
        if (origSlice.remainingBitsCount() < 267 || origSlice.preloadUint(3) != 4) { return; }
        val senderAddr = origSlice.loadAddress();
        if (senderAddr != st.owner) { return; }
        st.balance = ((st.balance as int) + amount) as coins;
        st.save();
    }
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty()) {
        return;
    }

    val op = body.loadUint(32);

    // Standard TEP-74 transfer -> internal_transfer
    if (op == OP_JETTON_TRANSFER) {
        val queryId = body.loadUint(64);
        val amount = body.loadCoins();
        val destination = body.loadAddress();
        val responseDest = body.loadAddressOpt();
        val _customPayload = body.loadMaybeRef();
        val forwardTonAmount = body.loadCoins();
        val fwdPayload = body;

        var st = WtonWalletStorage.load();
        assert(in.senderAddress == st.owner) throw 705;
        assert((amount as int) > 0 && st.balance >= amount) throw 706;

        val fwdFee = in.originalForwardFee;
        val fwdCount: int = (forwardTonAmount as int) > 0 ? 2 : 1;
        assert((in.valueCoins as int) > (forwardTonAmount as int) + fwdCount * (fwdFee as int) + (GAS_CONSUMPTION as int)) throw 709;

        st.balance -= amount;
        st.save();

        var intBody = beginCell()
            .storeUint(OP_JETTON_INTERNAL_TRANSFER, 32)
            .storeUint(queryId, 64)
            .storeCoins(amount)
            .storeAddress(st.owner)
            .storeAddressOpt(responseDest)
            .storeCoins(forwardTonAmount);
        storeEitherForwardPayload(mutate intBody, fwdPayload);

        val (myWc, _) = parseStdAddress(contract.getAddress());
        val toWallet = calcWtonWalletAutoDeploy(destination, st.master, st.walletCode, myWc);
        val msg = createMessage({
            bounce: BounceMode.Only256BitsOfBody,
            value: 0,
            dest: toWallet,
            body: intBody.endCell(),
        });
        msg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        return;
    }

    // Standard TEP-74 internal_transfer (from master mint or peer wallet)
    if (op == OP_JETTON_INTERNAL_TRANSFER) {
        val queryId = body.loadUint(64);
        val amount = body.loadCoins();
        val fromAddr = body.loadAddress();
        val responseDest = body.loadAddressOpt();
        val forwardTonAmount = body.loadCoins();
        val fwdPayload = body;

        var st = WtonWalletStorage.load();
        val (myWc, _) = parseStdAddress(contract.getAddress());
        val expectedFromWallet = calcWtonWalletAutoDeploy(fromAddr, st.master, st.walletCode, myWc).calculateAddress();
        assert(in.senderAddress == st.master || in.senderAddress == expectedFromWallet) throw 707;
        assert((amount as int) > 0) throw 706;

        st.balance += amount;
        st.save();

        val origBalance = contract.getOriginalBalance() as int;
        val msgValueInit = in.valueCoins as int;
        val balanceBefore = origBalance - msgValueInit;
        val minStor = MIN_TONS_FOR_STORAGE as int;
        val storageFee = balanceBefore < minStor ? (minStor - balanceBefore) : 0;
        var remaining = msgValueInit - storageFee - (GAS_CONSUMPTION as int);

        if ((forwardTonAmount as int) > 0) {
            val fwdFee = in.originalForwardFee as int;
            remaining -= ((forwardTonAmount as int) + fwdFee);

            var notifBody = beginCell()
                .storeUint(OP_JETTON_TRANSFER_NOTIFICATION, 32)
                .storeUint(queryId, 64)
                .storeCoins(amount)
                .storeAddress(fromAddr);
            storeEitherForwardPayload(mutate notifBody, fwdPayload);

            val notifMsg = createMessage({
                bounce: BounceMode.NoBounce,
                value: forwardTonAmount,
                dest: st.owner,
                body: notifBody.endCell(),
            });
            notifMsg.send(SEND_MODE_PAY_FEES_SEPARATELY);
        }

        if (responseDest != null && remaining > 0) {
            val excessesBody = beginCell()
                .storeUint(OP_JETTON_EXCESSES, 32)
                .storeUint(queryId, 64)
                .endCell();
            val excessesMsg = createMessage({
                bounce: BounceMode.NoBounce,
                value: remaining as coins,
                dest: responseDest,
                body: excessesBody,
            });
            excessesMsg.send(SEND_MODE_IGNORE_ERRORS);
        }
        return;
    }

    // Standard TEP-74 burn: owner burns wTON and asks master to unlock native TON 1:1
    if (op == OP_JETTON_BURN) {
        val queryId = body.loadUint(64);
        val amount = body.loadCoins();
        val responseDest = body.loadAddress();
        if (body.remainingBitsCount() > 0) {
            val _customPayload = body.loadMaybeRef();
        }

        var st = WtonWalletStorage.load();
        assert(in.senderAddress == st.owner) throw 705;
        assert((amount as int) > 0 && st.balance >= amount) throw 706;

        val origBalance = contract.getOriginalBalance() as int;
        val msgValueInit = in.valueCoins as int;
        val balanceBefore = origBalance - msgValueInit;
        val minStor = MIN_TONS_FOR_STORAGE as int;
        val storageFee = balanceBefore < minStor ? (minStor - balanceBefore) : 0;
        val remaining = msgValueInit - storageFee - (GAS_CONSUMPTION as int);
        assert(remaining > 0) throw 709;

        st.balance -= amount;
        st.save();

        val notifBody = beginCell()
            .storeUint(OP_JETTON_BURN_NOTIFICATION, 32)
            .storeUint(queryId, 64)
            .storeCoins(amount)
            .storeAddress(st.owner)
            .storeAddress(responseDest)
            .endCell();
        val notifMsg = createMessage({
            bounce: BounceMode.RichBounce,
            value: remaining as coins,
            dest: st.master,
            body: notifBody,
        });
        notifMsg.send(SEND_MODE_PAY_FEES_SEPARATELY);
        return;
    }

    throw 0xffff;
}

get fun get_wallet_data(): (coins, address, address, cell) {
    val st = WtonWalletStorage.load();
    return (st.balance, st.owner, st.master, st.walletCode);
}

get fun get_wton_wallet_data(): (coins, address, address, cell) {
    val st = WtonWalletStorage.load();
    return (st.balance, st.owner, st.master, st.walletCode);
}
