tolk 1.5

import "../common/opcodes"

// ============================================================
// Test-Only Jetton v2 Master (TON USDT-style wallet layout)
// ============================================================

const OP_JETTON_MINT: uint32 = 21;

struct MasterV2Storage {
    totalSupply: coins
    admin: address
    content: cell
    walletCode: cell
}

fun MasterV2Storage.load(): MasterV2Storage {
    return MasterV2Storage.fromCell(contract.getData());
}

fun MasterV2Storage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun calcV2WalletAutoDeploy(owner: address, master: address, walletCode: cell): AutoDeployAddress {
    val initData = beginCell()
        .storeUint(0, 4)
        .storeCoins(0)
        .storeAddress(owner)
        .storeAddress(master)
        .endCell();
    return {
        workchain: BASECHAIN,
        stateInit: { code: walletCode, data: initData },
    };
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty()) {
        return;
    }

    val op = body.loadUint(32);
    if (op == OP_JETTON_MINT) {
        var st = MasterV2Storage.load();
        assert(in.senderAddress == st.admin) throw 73;

        val _queryId = body.loadUint(64);
        val toAddress = body.loadAddress();
        val tonAmount = body.loadCoins();
        val masterMsg = body.loadRef();

        var ms = masterMsg.beginParse();
        val innerOp = ms.loadUint(32);
        assert(innerOp == OP_JETTON_INTERNAL_TRANSFER) throw 74;
        val _innerQueryId = ms.loadUint(64);
        val jettonAmount = ms.loadCoins();

        st.totalSupply += jettonAmount;
        st.save();

        val toWallet = calcV2WalletAutoDeploy(toAddress, contract.getAddress(), st.walletCode);
        val msg = createMessage({
            bounce: BounceMode.Only256BitsOfBody,
            value: tonAmount,
            dest: toWallet,
            body: masterMsg,
        });
        msg.send(SEND_MODE_PAY_FEES_SEPARATELY);
        return;
    }

    throw 0xffff;
}

get fun get_wallet_address(owner: address): address {
    val st = MasterV2Storage.load();
    return calcV2WalletAutoDeploy(owner, contract.getAddress(), st.walletCode).calculateAddress();
}

get fun get_jetton_data(): (coins, int, address, cell, cell) {
    val st = MasterV2Storage.load();
    return (st.totalSupply, -1, st.admin, st.content, st.walletCode);
}
