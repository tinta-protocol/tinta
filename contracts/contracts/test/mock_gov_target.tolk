tolk 1.5

// ============================================================
// Test-Only Governance Target
// Togglable compute failure (for H-7 bounce-rollback tests) and
// execution counter. Not part of production deployment.
// ============================================================

struct GovTargetStorage {
    fail: bool
    counter: uint32
    lastOp: uint32
}

fun GovTargetStorage.load(): GovTargetStorage {
    return GovTargetStorage.fromCell(contract.getData());
}

fun GovTargetStorage.save(self) {
    contract.setData(self.toCell());
}

fun onExternalMessage(inMsg: slice) {
    throw 107;
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty()) {
        return;
    }
    val op = body.loadUint(32);
    if (op == 1) {
        var st = GovTargetStorage.load();
        st.fail = body.loadBool();
        st.save();
        return;
    }
    var st = GovTargetStorage.load();
    if (st.fail) {
        throw 777;
    }
    st.counter += 1;
    st.lastOp = op;
    st.save();
}

get fun getCounter(): uint32 {
    return GovTargetStorage.load().counter;
}

get fun getLastOp(): uint32 {
    return GovTargetStorage.load().lastOp;
}
