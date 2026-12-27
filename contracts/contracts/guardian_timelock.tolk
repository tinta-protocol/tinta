tolk 1.5

import "common/opcodes"
import "common/wotsc256"

// ============================================================
// Aegis TON-PQ: GuardianTimelock
// k-of-m WOTS+C-256 governance multisig with mandatory 24-48h
// timelock, instant emergency pause, and canonical market registry.
// ============================================================

const DOM_GOV: uint64                = 0x4145474953474f56; // "AEGISGOV"
const MIN_TIMELOCK_DELAY: uint32     = 86400;              // 24 hours
const DEFAULT_TIMELOCK_DELAY: uint32 = 86400;              // 24 hours
const MAX_TIMELOCK_DELAY: uint32     = 172800;             // 48 hours
const TIMELOCK_GRACE_PERIOD: uint32  = 604800;             // 7 days execution grace
const GOV_EXEC_GAS: coins            = 50000000;           // 0.05 TON default outbound gas

// External timelocked executions use RichBounce so a transient target failure
// rolls back q.executed and allows retry within grace. Only one external
// execution may be pending bounce-correlation at a time; after this bounded
// window an un-bounced (silent/successful) pending slot is considered expired,
// so a non-bouncing target can never wedge governance permanently.
const PENDING_EXEC_TIMEOUT_SEC: uint32 = 300; // 5 minutes >> TON bounce delivery latency

// Internal self-targeted timelocked payload opcodes
const SELF_OP_REGISTER_MARKET: uint32 = 0xae5f0001;
const SELF_OP_ROTATE_GUARDIAN: uint32 = 0xae5f0002;

// Rotation sub-actions (executed only via timelocked self-execution)
const GOV_ROTATE_SET_SIGNER: uint8    = 0;
const GOV_ROTATE_REMOVE_SIGNER: uint8 = 1;
const GOV_ROTATE_SET_THRESHOLD: uint8 = 2;
const GOV_ROTATE_SET_DELAY: uint8     = 3;

struct SignerRecord {
    xmssRoot: uint256
    pkSeed: uint256
    height: uint8
    slots: Cell<FourSlots>
}

struct QueuedTx {
    target: address
    payload: cell
    eta: uint32
    valueCoins: coins
    executed: bool
    cancelled: bool
    executedAt: uint32
}

@inline
fun loadQueuedTx(cellRef: cell): QueuedTx {
    var s = cellRef.beginParse();
    val target = s.loadAddress();
    val payload = s.loadRef();
    val eta = s.loadUint(32) as uint32;
    val valueCoins = s.loadCoins();
    val executed = s.loadBool();
    val cancelled = s.loadBool();
    // Backward-compatible: legacy queue cells omit executedAt (treated as stale).
    var executedAt: uint32 = 0;
    if (s.remainingBitsCount() >= 32) {
        executedAt = s.loadUint(32) as uint32;
    }
    return QueuedTx {
        target,
        payload,
        eta,
        valueCoins,
        executed,
        cancelled,
        executedAt,
    };
}

@inline
fun storeQueuedTx(q: QueuedTx): Cell<QueuedTx> {
    return beginCell()
        .storeAddress(q.target)
        .storeRef(q.payload)
        .storeUint(q.eta, 32)
        .storeCoins(q.valueCoins)
        .storeBool(q.executed)
        .storeBool(q.cancelled)
        .storeUint(q.executedAt, 32)
        .endCell() as Cell<QueuedTx>;
}

struct GuardianStorage {
    networkId: int32
    threshold: uint8
    signerCount: uint8
    delaySec: uint32
    nextTxId: uint64
    signers: map<uint8, Cell<SignerRecord>>
    markets: map<uint8, address>
    queue: map<uint64, Cell<QueuedTx>>
    retiredRoots: map<uint256, bool>
    pendingExecTxId: uint64
    pendingExecTargetHash: uint256
    pendingExecPayloadHash: uint256
}

fun GuardianStorage.load(): GuardianStorage {
    return GuardianStorage.fromCell(contract.getData());
}

fun GuardianStorage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun isPendingExecActive(st: GuardianStorage, nowTs: int): bool {
    if (st.pendingExecTxId == 0) { return false; }
    val found = st.queue.get(st.pendingExecTxId);
    if (!found.isFound) { return false; }
    val pq = loadQueuedTx(found.loadValue());
    if (!pq.executed || pq.cancelled || pq.executedAt == 0) { return false; }
    return nowTs <= (pq.executedAt as int) + (PENDING_EXEC_TIMEOUT_SEC as int);
}

fun verifyAndConsumeQuorum(
    mutate st: GuardianStorage,
    payloadHash: uint256,
    sigCount: uint8,
    sigListRef: cell
) {
    assert(sigCount <= 32) throw ERR_INVALID_PARAM;
    assert(st.threshold >= 1 && sigCount >= st.threshold) throw ERR_PQ_QUORUM_INSUFFICIENT;

    val (wc, addrHash) = parseStdAddress(contract.getAddress());
    val nowTs = blockchain.now();
    var sigListSlice = sigListRef.beginParse();
    var seenMask: int = 0;
    var i: int = 0;

    while (i < (sigCount as int)) {
        val signerId = sigListSlice.loadUint(8) as uint8;
        val leafIdx = sigListSlice.loadUint(32) as uint32;
        val validUntil = sigListSlice.loadUint(32) as uint32;
        val sigCell = sigListSlice.loadRef();
        if (i + 1 < (sigCount as int)) {
            sigListSlice = sigListSlice.loadRef().beginParse();
        }

        // Distinct signer check (1 << 0..255 fits in signed 257-bit TVM int)
        val maskBit = 1 << (signerId as int);
        assert((seenMask & maskBit) == 0) throw ERR_PQ_QUORUM_INSUFFICIENT;
        seenMask = seenMask | maskBit;

        assert(nowTs <= (validUntil as int)) throw ERR_EXPIRED;

        val found = st.signers.get(signerId);
        assert(found.isFound) throw ERR_UNAUTHORIZED;
        var rec = found.loadValue().load();

        // Consume leaf in signer's 4-device sliding window
        val updatedSlots = consumeFourSlotLeaf(rec.slots.load(), rec.height as int, leafIdx as int);

        val msgHash = computeWotsMsgHash(wc, addrHash, st.networkId, leafIdx, validUntil, payloadHash);
        val ok = verifyWotsC256(sigCell, msgHash, rec.pkSeed, rec.xmssRoot, leafIdx, rec.height as int);
        assert(ok) throw ERR_PQ_ROOT_MISMATCH;

        rec.slots = updatedSlots.toCell();
        st.signers.set(signerId, rec.toCell());
        i += 1;
    }
    sigListSlice.assertEnd();
}

@inline
fun enqueueTx(
    mutate st: GuardianStorage,
    target: address,
    payload: cell,
    valueCoins: coins,
    delay: uint32
): uint64 {
    val txId = st.nextTxId;
    st.nextTxId += 1;
    val eta = (blockchain.now() + (delay as int)) as uint32;
    val q = QueuedTx {
        target,
        payload,
        eta,
        valueCoins,
        executed: false,
        cancelled: false,
        executedAt: 0,
    };
    st.queue.set(txId, storeQueuedTx(q));
    return txId;
}

// Preserve all pre-existing contract TON above MIN_STORAGE_RESERVE so
// SEND_MODE_CARRY_ALL_BALANCE can only forward value originating from the current inbound message.
@inline
fun reservePreFunded(inValue: coins) {
    val origBal = contract.getOriginalBalance() as int;
    val inVal = inValue as int;
    val preBal = origBal > inVal ? (origBal - inVal) : 0;
    val minRes = MIN_STORAGE_RESERVE as int;
    val reserveAmt = preBal > minRes ? preBal : minRes;
    reserveGramsOnBalance(reserveAmt as coins, RESERVE_MODE_AT_MOST);
}

@inline
fun refundExcess(inValue: coins, dest: address) {
    reservePreFunded(inValue);
    val excess = createMessage({
        bounce: BounceMode.NoBounce,
        value: 0,
        dest,
    });
    excess.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
}

fun onExternalMessage(inMsg: slice) {
    // Reject ALL external messages unconditionally before acceptExternalMessage()
    throw ERR_EXTERNAL_FORBIDDEN;
}

fun onBouncedMessage(in: InMessageBounced) {
    // Roll back q.executed if a timelocked external target call bounced (transient target failure)
    if (in.valueCoins < MIN_OP_GAS_BOUNCE) { return; }
    var bs = in.bouncedBody;
    if (bs.remainingBitsCount() < 32 + 8 + 32 || bs.remainingRefsCount() < 2) { return; }
    val tag = bs.preloadUint(32);
    if (tag != 0xfffffffe) { return; }
    var rb = bs;
    rb.loadUint(32);
    val originalBody = rb.loadRef();
    var st = GuardianStorage.load();
    if (st.pendingExecTxId == 0) { return; }
    val txId = st.pendingExecTxId;
    val found = st.queue.get(txId);
    if (!found.isFound) { return; }
    var q = loadQueuedTx(found.loadValue());
    val (_, senderHash) = parseStdAddress(in.senderAddress);
    if (senderHash != st.pendingExecTargetHash) { return; }
    if (in.senderAddress != q.target) { return; }
    if (originalBody.hash() != st.pendingExecPayloadHash) { return; }
    st.pendingExecTxId = 0;
    st.pendingExecTargetHash = 0;
    st.pendingExecPayloadHash = 0;
    if (q.executed && !q.cancelled) {
        q.executed = false;
        q.executedAt = 0;
        st.queue.set(txId, storeQueuedTx(q));
    }
    st.save();
    return;
}

@inline
fun preloadGovSigCount(op: uint32, body: slice): int {
    var s = body;
    if (op == OP_GOV_PAUSE_NOW || op == OP_GOV_UNPAUSE) {
        val _target = s.loadAddress();
        return s.loadUint(8) as int;
    }
    if (op == OP_GOV_QUEUE) {
        val _target = s.loadAddress();
        val _value = s.loadCoins();
        s.skipBits(32);
        return s.loadUint(8) as int;
    }
    if (op == OP_GOV_CANCEL) {
        s.skipBits(64);
        return s.loadUint(8) as int;
    }
    if (op == OP_GOV_REGISTER_MARKET) {
        s.skipBits(8);
        val _pool = s.loadAddress();
        return s.loadUint(8) as int;
    }
    if (op == OP_GOV_ROTATE_GUARDIAN) {
        s.skipBits(8);
        return s.loadUint(8) as int;
    }
    return 0;
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty()) {
        return; // Allow plain TON funding top-ups
    }
    if (body.remainingBitsCount() < 32) {
        return;
    }
    val op = body.loadUint(32) as uint32;

    // R-1: reject unknown opcodes immediately before Storage.load().
    val knownGovOp =
        op == OP_GOV_PAUSE_NOW ||
        op == OP_GOV_UNPAUSE ||
        op == OP_GOV_QUEUE ||
        op == OP_GOV_EXECUTE ||
        op == OP_GOV_CANCEL ||
        op == OP_GOV_REGISTER_MARKET ||
        op == OP_GOV_ROTATE_GUARDIAN;
    if (!knownGovOp) {
        throw 0xffff;
    }
    // H-1: reject zero/dust-value WOTS spam before Storage.load()/verifyWotsC256.
    // Empty-body plain TON top-ups already returned above and remain free.
    assert(in.valueCoins >= MIN_OP_GAS_GOV_BASE) throw ERR_INSUFFICIENT_GAS;
    if (body.remainingBitsCount() < 64) {
        return;
    }
    val opId = body.loadUint(64) as uint64;
    if (op != OP_GOV_EXECUTE) {
        val sigCount = preloadGovSigCount(op, body);
        if (sigCount <= 32) {
            assert(
                (in.valueCoins as int) >= (MIN_OP_GAS_GOV_BASE as int) + sigCount * (MIN_OP_GAS_WOTS_PER_SIG as int)
            ) throw ERR_INSUFFICIENT_GAS;
        }
    }

    var st = GuardianStorage.load();

    if (op == OP_GOV_PAUSE_NOW) {
        // Emergency pause: ZERO delay after k-of-m WOTS+C-256 quorum
        val targetPool = body.loadAddress();
        val sigCount = body.loadUint(8) as uint8;
        val sigListRef = body.loadRef();
        val (tWc, tHash) = parseStdAddress(targetPool);
        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(DOM_GOV, 64)
                .storeUint(OP_GOV_PAUSE_NOW, 32)
                .storeUint(opId, 64)
                .storeInt(tWc, 8)
                .storeUint(tHash, 256)
        );
        verifyAndConsumeQuorum(mutate st, payloadHash, sigCount, sigListRef);
        // Commit consumed signer leaves BEFORE outbound pause message
        st.save();

        val pauseBody = beginCell()
            .storeUint(OP_POOL_SET_PAUSE, 32)
            .storeUint(opId, 64)
            .storeBool(true)
            .endCell();
        reservePreFunded(in.valueCoins);
        val pauseMsg = createMessage({
            bounce: BounceMode.NoBounce,
            value: GOV_EXEC_GAS,
            dest: targetPool,
            body: pauseBody,
        });
        pauseMsg.send(SEND_MODE_REGULAR | SEND_MODE_BOUNCE_ON_ACTION_FAIL);
        val excess = createMessage({
            bounce: BounceMode.NoBounce,
            value: 0,
            dest: in.senderAddress,
        });
        excess.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
        return;
    }

    if (op == OP_GOV_UNPAUSE) {
        // Unpause MUST pass through the mandatory timelock queue
        val targetPool = body.loadAddress();
        val sigCount = body.loadUint(8) as uint8;
        val sigListRef = body.loadRef();
        val (tWc, tHash) = parseStdAddress(targetPool);
        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(DOM_GOV, 64)
                .storeUint(OP_GOV_UNPAUSE, 32)
                .storeUint(opId, 64)
                .storeInt(tWc, 8)
                .storeUint(tHash, 256)
        );
        verifyAndConsumeQuorum(mutate st, payloadHash, sigCount, sigListRef);

        val unpauseBody = beginCell()
            .storeUint(OP_POOL_SET_PAUSE, 32)
            .storeUint(opId, 64)
            .storeBool(false)
            .endCell();
        enqueueTx(mutate st, targetPool, unpauseBody, GOV_EXEC_GAS, st.delaySec);
        st.save();
        refundExcess(in.valueCoins, in.senderAddress);
        return;
    }

    if (op == OP_GOV_QUEUE) {
        val target = body.loadAddress();
        val valueCoins = body.loadCoins();
        val delayOverride = body.loadUint(32) as uint32;
        val sigCount = body.loadUint(8) as uint8;
        val sigListRef = body.loadRef();
        val opPayloadCell = body.loadRef();

        val delay = delayOverride == 0 ? st.delaySec : delayOverride;
        assert(delay >= st.delaySec && delay <= MAX_TIMELOCK_DELAY) throw ERR_INVALID_PARAM;

        val (tWc, tHash) = parseStdAddress(target);
        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(DOM_GOV, 64)
                .storeUint(OP_GOV_QUEUE, 32)
                .storeUint(opId, 64)
                .storeInt(tWc, 8)
                .storeUint(tHash, 256)
                .storeUint(valueCoins as int, 128)
                .storeUint(delayOverride, 32)
                .storeUint(opPayloadCell.hash(), 256)
        );
        verifyAndConsumeQuorum(mutate st, payloadHash, sigCount, sigListRef);
        enqueueTx(mutate st, target, opPayloadCell, valueCoins, delay);
        st.save();
        refundExcess(in.valueCoins, in.senderAddress);
        return;
    }

    if (op == OP_GOV_EXECUTE) {
        // Permissionless execution once now >= eta
        val txId = body.loadUint(64) as uint64;
        val found = st.queue.get(txId);
        assert(found.isFound) throw ERR_INVALID_PARAM;
        var q = loadQueuedTx(found.loadValue());
        assert(!q.executed && !q.cancelled) throw ERR_DUPLICATE_OP;
        val nowTs = blockchain.now();
        assert(nowTs >= (q.eta as int)) throw ERR_TIMELOCK_NOT_READY;
        assert(nowTs <= (q.eta as int) + (TIMELOCK_GRACE_PERIOD as int)) throw ERR_EXPIRED;

        // Serialize external executions while a prior RichBounce correlation is
        // still fresh; after the bounded timeout a silent/successful target no
        // longer blocks governance.
        if (q.target != contract.getAddress() && isPendingExecActive(st, nowTs)) {
            throw ERR_EXECUTION_PENDING;
        }

        // Mark executed BEFORE any outbound call or self-state mutation
        q.executed = true;
        q.executedAt = nowTs as uint32;
        st.queue.set(txId, storeQueuedTx(q));

        if (q.target == contract.getAddress()) {
            var ps = q.payload.beginParse();
            val selfOp = ps.loadUint(32);
            if (selfOp == SELF_OP_REGISTER_MARKET) {
                val marketId = ps.loadUint(8) as uint8;
                val poolAddr = ps.loadAddress();
                st.markets.set(marketId, poolAddr);
            } else if (selfOp == SELF_OP_ROTATE_GUARDIAN) {
                val subAction = ps.loadUint(8) as uint8;
                var actionSlice = ps.loadRef().beginParse();
                if (subAction == GOV_ROTATE_SET_SIGNER) {
                    val signerId = actionSlice.loadUint(8) as uint8;
                    val xmssRoot = actionSlice.loadUint(256);
                    val pkSeed = actionSlice.loadUint(256);
                    val height = actionSlice.loadUint(8) as uint8;
                    assert(height >= 2 && height <= 16) throw ERR_INVALID_PARAM;
                    assert(xmssRoot != 0 && pkSeed != 0) throw ERR_INVALID_PARAM;
                    assert(!st.retiredRoots.exists(xmssRoot)) throw ERR_INVALID_PARAM;
                    val existing = st.signers.get(signerId);
                    if (existing.isFound) {
                        val prev = existing.loadValue().load();
                        assert(prev.xmssRoot != xmssRoot || prev.pkSeed != pkSeed) throw ERR_INVALID_PARAM;
                        st.retiredRoots.set(prev.xmssRoot, true);
                    } else {
                        st.signerCount += 1;
                    }
                    st.retiredRoots.set(xmssRoot, true);
                    val rec = SignerRecord {
                        xmssRoot,
                        pkSeed,
                        height,
                        slots: emptyFourSlots().toCell(),
                    };
                    st.signers.set(signerId, rec.toCell());
                } else if (subAction == GOV_ROTATE_REMOVE_SIGNER) {
                    val signerId = actionSlice.loadUint(8) as uint8;
                    val found = st.signers.get(signerId);
                    assert(found.isFound) throw ERR_INVALID_PARAM;
                    val prev = found.loadValue().load();
                    assert(st.signerCount > st.threshold) throw ERR_INVALID_PARAM;
                    st.retiredRoots.set(prev.xmssRoot, true);
                    st.signers.delete(signerId);
                    st.signerCount -= 1;
                } else if (subAction == GOV_ROTATE_SET_THRESHOLD) {
                    val newThreshold = actionSlice.loadUint(8) as uint8;
                    val minAllowed: int = st.signerCount >= 2 ? 2 : 1;
                    assert((newThreshold as int) >= minAllowed && newThreshold <= st.signerCount) throw ERR_INVALID_PARAM;
                    st.threshold = newThreshold;
                } else if (subAction == GOV_ROTATE_SET_DELAY) {
                    val newDelay = actionSlice.loadUint(32) as uint32;
                    assert(newDelay >= MIN_TIMELOCK_DELAY && newDelay <= MAX_TIMELOCK_DELAY) throw ERR_INVALID_PARAM;
                    st.delaySec = newDelay;
                } else {
                    throw ERR_INVALID_PARAM;
                }
            } else {
                throw ERR_INVALID_PARAM;
            }
            st.save();
            refundExcess(in.valueCoins, in.senderAddress);
            return;
        }

        val (_, targetHash) = parseStdAddress(q.target);
        val sendVal: coins = (q.valueCoins as int) > 0 ? q.valueCoins : GOV_EXEC_GAS;
        val origBal = contract.getOriginalBalance() as int;
        val inVal = in.valueCoins as int;
        val preBal = origBal > inVal ? (origBal - inVal) : 0;
        val callerBudget = inVal > (MIN_OP_GAS_GOV_BASE as int) ? (inVal - (MIN_OP_GAS_GOV_BASE as int)) : 0;
        val prefundDraw = ((q.valueCoins as int) > 0 && (sendVal as int) > callerBudget)
            ? ((sendVal as int) - callerBudget) : 0;
        val targetPreBal = preBal > prefundDraw ? (preBal - prefundDraw) : 0;
        val reserveAmt = targetPreBal > (MIN_STORAGE_RESERVE as int) ? targetPreBal : (MIN_STORAGE_RESERVE as int);
        assert(origBal - reserveAmt >= (sendVal as int) + 20000000) throw ERR_INSUFFICIENT_GAS;
        st.pendingExecTxId = txId;
        st.pendingExecTargetHash = targetHash;
        st.pendingExecPayloadHash = q.payload.hash();
        st.save();
        reserveToncoinsOnBalance(reserveAmt as coins, RESERVE_MODE_AT_MOST);
        val outMsg = createMessage({
            bounce: BounceMode.RichBounce,
            value: sendVal,
            dest: q.target,
            body: q.payload,
        });
        outMsg.send(SEND_MODE_REGULAR | SEND_MODE_BOUNCE_ON_ACTION_FAIL);
        val excess = createMessage({
            bounce: BounceMode.NoBounce,
            value: 0,
            dest: in.senderAddress,
        });
        excess.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
        return;
    }

    if (op == OP_GOV_CANCEL) {
        val txId = body.loadUint(64) as uint64;
        val sigCount = body.loadUint(8) as uint8;
        val sigListRef = body.loadRef();

        val found = st.queue.get(txId);
        assert(found.isFound) throw ERR_INVALID_PARAM;
        var q = loadQueuedTx(found.loadValue());
        assert(!q.executed && !q.cancelled) throw ERR_DUPLICATE_OP;

        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(DOM_GOV, 64)
                .storeUint(OP_GOV_CANCEL, 32)
                .storeUint(opId, 64)
                .storeUint(txId, 64)
        );
        verifyAndConsumeQuorum(mutate st, payloadHash, sigCount, sigListRef);

        q.cancelled = true;
        st.queue.set(txId, storeQueuedTx(q));
        st.save();
        refundExcess(in.valueCoins, in.senderAddress);
        return;
    }

    if (op == OP_GOV_REGISTER_MARKET) {
        // Canonical registry for Market 0 (TON/USDT), Market 1 (tsTON/USDT), Market 2 (tsTON/TON) — timelocked
        val marketId = body.loadUint(8) as uint8;
        val poolAddr = body.loadAddress();
        val sigCount = body.loadUint(8) as uint8;
        val sigListRef = body.loadRef();

        val (pWc, pHash) = parseStdAddress(poolAddr);
        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(DOM_GOV, 64)
                .storeUint(OP_GOV_REGISTER_MARKET, 32)
                .storeUint(opId, 64)
                .storeUint(marketId, 8)
                .storeInt(pWc, 8)
                .storeUint(pHash, 256)
        );
        verifyAndConsumeQuorum(mutate st, payloadHash, sigCount, sigListRef);

        val regPayload = beginCell()
            .storeUint(SELF_OP_REGISTER_MARKET, 32)
            .storeUint(marketId, 8)
            .storeAddress(poolAddr)
            .endCell();
        enqueueTx(mutate st, contract.getAddress(), regPayload, 0, st.delaySec);
        st.save();
        refundExcess(in.valueCoins, in.senderAddress);
        return;
    }

    if (op == OP_GOV_ROTATE_GUARDIAN) {
        // Signer/threshold/delay rotation — timelocked
        val subAction = body.loadUint(8) as uint8;
        val sigCount = body.loadUint(8) as uint8;
        val sigListRef = body.loadRef();
        val actionPayload = body.loadRef();

        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(DOM_GOV, 64)
                .storeUint(OP_GOV_ROTATE_GUARDIAN, 32)
                .storeUint(opId, 64)
                .storeUint(subAction, 8)
                .storeUint(actionPayload.hash(), 256)
        );
        verifyAndConsumeQuorum(mutate st, payloadHash, sigCount, sigListRef);

        val rotPayload = beginCell()
            .storeUint(SELF_OP_ROTATE_GUARDIAN, 32)
            .storeUint(subAction, 8)
            .storeRef(actionPayload)
            .endCell();
        enqueueTx(mutate st, contract.getAddress(), rotPayload, 0, st.delaySec);
        st.save();
        refundExcess(in.valueCoins, in.senderAddress);
        return;
    }

    throw 0xffff;
}

// ============================================================
// Get-Methods
// ============================================================

get fun getGovState(): (uint8, uint8, uint32, uint64) {
    val st = GuardianStorage.load();
    return (st.threshold, st.signerCount, st.delaySec, st.nextTxId);
}

get fun getMarketAddress(marketId: uint8): address? {
    val st = GuardianStorage.load();
    val res = st.markets.get(marketId);
    if (!res.isFound) {
        return null;
    }
    return res.loadValue();
}

get fun getQueuedTx(txId: uint64): (bool, address?, cell?, uint32, coins, bool, bool) {
    val st = GuardianStorage.load();
    val res = st.queue.get(txId);
    if (!res.isFound) {
        return (false, null, null, 0, 0, false, false);
    }
    val q = loadQueuedTx(res.loadValue());
    return (true, q.target, q.payload, q.eta, q.valueCoins, q.executed, q.cancelled);
}

get fun getSignerInfo(signerId: uint8): (bool, uint256, uint256, uint8, Cell<FourSlots>?) {
    val st = GuardianStorage.load();
    val res = st.signers.get(signerId);
    if (!res.isFound) {
        return (false, 0, 0, 0, null);
    }
    val rec = res.loadValue().load();
    return (true, rec.xmssRoot, rec.pkSeed, rec.height, rec.slots);
}

get fun getTimelockDelay(): uint32 {
    return GuardianStorage.load().delaySec;
}
