tolk 1.5

import "../common/opcodes"

// ============================================================
// Test-Only Authentic TEP-74 Jetton Wallet (with Silent-Bounce Mode)
// Used solely in Sandbox integration tests to verify Pool Jetton
// transfers, transfer_notification gating, excesses, and
// silent-bounce quarantine recovery.
// ============================================================

const OP_TEST_SET_SILENT_BOUNCE: uint32 = 0xdead0001;
const MIN_TONS_FOR_STORAGE: coins     = 10000000; // 0.01 TON
const GAS_CONSUMPTION: coins          = 15000000; // 0.015 TON

struct WalletStorage {
    balance: coins
    owner: address
    master: address
    walletCode: cell
    silentBounceMode: bool
}

fun WalletStorage.load(): WalletStorage {
    return WalletStorage.fromCell(contract.getData());
}

fun WalletStorage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun calcWalletAutoDeploy(owner: address, master: address, walletCode: cell): AutoDeployAddress {
    val initData = WalletStorage {
        balance: 0,
        owner,
        master,
        walletCode,
        silentBounceMode: false,
    }.toCell();
    return {
        workchain: BASECHAIN,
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
    // Inline Either.left: keep inline only if comfortably small; otherwise promote to Either.right ref
    // so the message root cell can never overflow 1023 bits.
    if (tmp.remainingBitsCount() <= 120 && tmp.remainingRefsCount() <= 2) {
        b.storeBool(false);
        b.storeSlice(tmp);
    } else {
        b.storeBool(true);
        b.storeRef(beginCell().storeSlice(tmp).endCell());
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    var s = in.bouncedBody;
    s.skipBouncedPrefix();
    val op = s.loadUint(32);
    if (op == OP_JETTON_INTERNAL_TRANSFER) {
        val _queryId = s.loadUint(64);
        val amount = s.loadCoins();
        var st = WalletStorage.load();
        st.balance += amount;
        st.save();
        // Deliberately silent: zero notification and zero excesses emitted!
        // Models authentic TEP-74 silent bounce to test Pool quarantine.
    }
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty()) {
        return;
    }

    val op = body.loadUint(32);

    if (op == OP_TEST_SET_SILENT_BOUNCE) {
        // Test-only toggle (does not alter StateInit address)
        var st = WalletStorage.load();
        st.silentBounceMode = body.loadBool();
        st.save();
        return;
    }

    if (op == OP_JETTON_TRANSFER) {
        val queryId = body.loadUint(64);
        val amount = body.loadCoins();
        val destination = body.loadAddress();
        val responseDest = body.loadAddressOpt();
        val _customPayload = body.loadMaybeRef();
        val forwardTonAmount = body.loadCoins();
        val fwdPayload = body;

        var st = WalletStorage.load();
        assert(in.senderAddress == st.owner) throw 705;
        assert(st.balance >= amount) throw 706;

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

        val toWallet = calcWalletAutoDeploy(destination, st.master, st.walletCode);
        val msg = createMessage({
            bounce: BounceMode.Only256BitsOfBody,
            value: 0,
            dest: toWallet,
            body: intBody.endCell(),
        });
        msg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        return;
    }

    if (op == OP_JETTON_INTERNAL_TRANSFER) {
        val queryId = body.loadUint(64);
        val amount = body.loadCoins();
        val fromAddr = body.loadAddress();
        val responseDest = body.loadAddressOpt();
        val forwardTonAmount = body.loadCoins();
        val fwdPayload = body;

        var st = WalletStorage.load();
        val expectedFromWallet = calcWalletAutoDeploy(fromAddr, st.master, st.walletCode).calculateAddress();
        assert(in.senderAddress == st.master || in.senderAddress == expectedFromWallet) throw 707;

        // Silent-bounce test mode: throw BEFORE crediting balance or sending notification/excesses!
        if (st.silentBounceMode) {
            throw 709;
        }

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

    throw 0xffff;
}

get fun get_wallet_data(): (coins, address, address, cell) {
    val st = WalletStorage.load();
    return (st.balance, st.owner, st.master, st.walletCode);
}

get fun get_silent_bounce_mode(): bool {
    return WalletStorage.load().silentBounceMode;
}
