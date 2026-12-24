tolk 1.5

import "../common/opcodes"

// ============================================================
// Test-Only TEP-74 Jetton v2 Wallet (TON USDT-style StateInit data)
// StateInit.data layout (NO embedded walletCode ref):
//   status: uint4 = 0
//   balance: coins
//   owner: address
//   master: address
// ============================================================

const MIN_TONS_FOR_STORAGE: coins = 10000000; // 0.01 TON
const GAS_CONSUMPTION: coins      = 15000000; // 0.015 TON

struct WalletV2Storage {
    status: uint4
    balance: coins
    owner: address
    master: address
}

fun WalletV2Storage.load(): WalletV2Storage {
    return WalletV2Storage.fromCell(contract.getData());
}

fun WalletV2Storage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun calcV2WalletAutoDeploy(
    owner: address,
    master: address,
    walletCode: cell,
    workchain: int8
): AutoDeployAddress {
    val initData = WalletV2Storage {
        status: 0,
        balance: 0,
        owner,
        master,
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
    var s = in.bouncedBody;
    s.skipBouncedPrefix();
    val op = s.loadUint(32);
    if (op == OP_JETTON_INTERNAL_TRANSFER) {
        val _queryId = s.loadUint(64);
        val amount = s.loadCoins();
        var st = WalletV2Storage.load();
        st.balance += amount;
        st.save();
    }
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty()) {
        return;
    }

    val op = body.loadUint(32);

    if (op == OP_JETTON_TRANSFER) {
        val queryId = body.loadUint(64);
        val amount = body.loadCoins();
        val destination = body.loadAddress();
        val responseDest = body.loadAddressOpt();
        val _customPayload = body.loadMaybeRef();
        val forwardTonAmount = body.loadCoins();
        val fwdPayload = body;

        var st = WalletV2Storage.load();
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
        val toWallet = calcV2WalletAutoDeploy(destination, st.master, contract.getCode(), myWc);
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

        var st = WalletV2Storage.load();
        val (myWc, _) = parseStdAddress(contract.getAddress());
        val expectedFromWallet = calcV2WalletAutoDeploy(fromAddr, st.master, contract.getCode(), myWc).calculateAddress();
        assert(in.senderAddress == st.master || in.senderAddress == expectedFromWallet) throw 707;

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
    val st = WalletV2Storage.load();
    return (st.balance, st.owner, st.master, contract.getCode());
}

get fun get_status(): uint4 {
    return WalletV2Storage.load().status;
}
