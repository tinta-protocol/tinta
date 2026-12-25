tolk 1.5

import "common/opcodes"
import "common/math"
import "common/wotsc256"

// ============================================================
// Aegis TON-PQ: UserPosition Actor
// Deterministic StateInit(pool_addr, owner_hash)
//   - Strictly separated non-negative supShares, colShares,
//     debtShares, pendingWdCol, pendingWdSup
//   - Mandatory Full-PQ WOTS+C-256 + 4-slot device sliding window
//     (updated BEFORE outbound messages!)
//   - Unconditionally rejects ALL external messages
//   - Lock-independent OP_REP_EXEC and OP_LIQ_EXEC
//   - True 2PC OP_BRW_COMMIT live HF re-check + OP_POS_RETRY_RELEASE
//   - Full TVM v12 RichBounce + legacy 256-bit bounce handling
// ============================================================

const DEFAULT_T_LOCK_SEC: int = 120;

struct PosBalances {
    supShares: uint128
    colShares: uint128
    debtShares: uint128
    pendingWdCol: uint128
    pendingWdSup: uint128
    pendingBrwOpId: uint64
}

struct PosActiveOp {
    opId: uint64
    kind: uint8
    deadline: uint32
    pendingRecipientHash: uint256
    pendingAmount: uint128
    pendingShares: uint128
    isCol: bool
    hasPending: bool
}

struct PosPqAuth {
    xmssRoot: uint256
    pkSeed: uint256
    xmssHeight: uint8
    networkId: int32
    tep911BackupHash: uint256
    slots: Cell<FourSlots>
    retiredRoots: map<uint256, bool>
}

struct PendingReleaseEntry {
    recipientHash: uint256
    amount: uint128
    debtShares: uint128
}

struct UserPosStorage {
    initialized: bool
    poolAddr: address
    ownerHash: uint256
    balances: Cell<PosBalances>
    activeOp: Cell<PosActiveOp>
    pqAuth: Cell<PosPqAuth>
    pendingReleaseOps: map<uint64, PendingReleaseEntry>
}

fun UserPosStorage.load(): UserPosStorage {
    return UserPosStorage.fromCell(contract.getData());
}

fun UserPosStorage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun emptyActiveOp(): PosActiveOp {
    return PosActiveOp {
        opId: 0,
        kind: OP_KIND_NONE,
        deadline: 0,
        pendingRecipientHash: 0,
        pendingAmount: 0,
        pendingShares: 0,
        isCol: false,
        hasPending: false,
    };
}

@inline
fun packWdOrExitReq(
    op: uint32,
    opId: uint64,
    ownerHash: uint256,
    isCol: bool,
    shares: uint128,
    freeColSharesAfter: uint128,
    debtShares: uint128,
    recipient: address,
    minAssetsOut: uint128,
    oracleProof: cell?
): cell {
    var det = beginCell()
        .storeAddress(recipient)
        .storeUint(minAssetsOut, 128);
    if (oracleProof != null) {
        det = det.storeBool(true).storeRef(oracleProof!);
    } else {
        det = det.storeBool(false);
    }
    return beginCell()
        .storeUint(op, 32)
        .storeUint(opId, 64)
        .storeUint(ownerHash, 256)
        .storeBool(isCol)
        .storeUint(shares, 128)
        .storeUint(freeColSharesAfter, 128)
        .storeUint(debtShares, 128)
        .storeRef(det.endCell())
        .endCell();
}

@inline
fun packBorrowReq(
    opId: uint64,
    ownerHash: uint256,
    amount: uint128,
    colShares: uint128,
    debtShares: uint128,
    recipient: address,
    maxDebtShares: uint128,
    oracleProof: cell
): cell {
    val det = beginCell()
        .storeAddress(recipient)
        .storeUint(maxDebtShares, 128)
        .storeRef(oracleProof)
        .endCell();
    return beginCell()
        .storeUint(OP_BRW_REQ, 32)
        .storeUint(opId, 64)
        .storeUint(ownerHash, 256)
        .storeUint(amount, 128)
        .storeUint(colShares, 128)
        .storeUint(debtShares, 128)
        .storeRef(det)
        .endCell();
}

@inline
fun processedOpKey(ownerHash: uint256, opId: uint64): uint256 {
    return sha256_1b_u(beginCell().storeUint(ownerHash, 256).storeUint(opId, 64));
}

@inline
fun packSimpleOpOwner(op: uint32, opId: uint64, ownerHash: uint256): cell {
    return beginCell()
        .storeUint(op, 32)
        .storeUint(opId, 64)
        .storeUint(ownerHash, 256)
        .endCell();
}

@inline
fun packSimpleOpOwnerKey(op: uint32, opId: uint64, ownerHash: uint256, opKey: uint256): cell {
    return beginCell()
        .storeUint(op, 32)
        .storeUint(opId, 64)
        .storeUint(ownerHash, 256)
        .storeUint(opKey, 256)
        .endCell();
}

@inline
fun verifyAndConsumePq(
    mutate st: UserPosStorage,
    leafIdx: uint32,
    validUntil: uint32,
    payloadHash: uint256,
    sigCell: cell
) {
    assert(st.initialized) throw ERR_UNAUTHORIZED;
    assert(blockchain.now() <= (validUntil as int)) throw ERR_EXPIRED;
    var pq = st.pqAuth.load();
    val (wc, addrHash) = parseStdAddress(contract.getAddress());
    val msgHash = computeWotsMsgHash(wc, addrHash, pq.networkId, leafIdx, validUntil, payloadHash);
    // Update 4-slot sliding window BEFORE outbound dispatch
    val updatedSlots = consumeFourSlotLeaf(pq.slots.load(), pq.xmssHeight as int, leafIdx as int);
    pq.slots = updatedSlots.toCell();
    st.pqAuth = pq.toCell();
    val ok = verifyWotsC256(sigCell, msgHash, pq.pkSeed, pq.xmssRoot, leafIdx, pq.xmssHeight as int);
    assert(ok) throw ERR_PQ_ROOT_MISMATCH;
}

@inline
fun reservePreFunded(inValue: coins) {
    val preBal = (contract.getOriginalBalance() as int) - (inValue as int);
    val minRes = MIN_STORAGE_RESERVE as int;
    val reserveAmt = preBal > minRes ? preBal : minRes;
    reserveGramsOnBalance(maxInt(reserveAmt, 0) as coins, RESERVE_MODE_AT_MOST);
}

@inline
fun sendToPool(poolAddr: address, body: cell, bounceMode: BounceMode, inValue: coins) {
    // Single outbound message per handler: mode 64 returns only remaining inbound value,
    // never sweeping pre-funded UserPosition TON.
    val msg = createMessage({
        bounce: bounceMode,
        value: 0,
        dest: poolAddr,
        body: body,
    });
    msg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
}

// Reject ALL external messages unconditionally before acceptExternalMessage()
fun onExternalMessage(inMsg: slice) {
    throw ERR_EXTERNAL_FORBIDDEN;
}

fun onBouncedMessage(in: InMessageBounced) {
    if (in.valueCoins < MIN_OP_GAS_BOUNCE) { return; }
    if (in.bouncedBody.remainingBitsCount() < 32) { return; }
    var bs = in.bouncedBody;
    val tag = bs.preloadUint(32);
    var origSlice = bs;
    if (tag == 0xfffffffe) {
        // RichBounce minimal header guard (tag 32 + bouncedByPhase 8 + exitCode 32 + 2 refs)
        if (bs.remainingBitsCount() < 32 + 8 + 32 || bs.remainingRefsCount() < 2) { return; }
        var rb = bs;
        rb.loadUint(32);
        val originalBody = rb.loadRef();
        origSlice = originalBody.beginParse();
    } else {
        origSlice.skipBouncedPrefix();
    }
    if (origSlice.remainingBitsCount() < 96) {
        return;
    }
    val (op, opId) = parseHeader(mutate origSlice);
    if (
        op != OP_WD_COL_REQ &&
        op != OP_WD_SUP_REQ &&
        op != OP_EMERGENCY_EXIT_REQ &&
        op != OP_BRW_REQ &&
        op != OP_REP_SETTLE &&
        op != OP_LIQ_SETTLE
    ) {
        // Includes OP_BRW_RELEASE (retained in pendingReleaseOps) and unknown ops.
        return;
    }

    var st = UserPosStorage.load();
    if (in.senderAddress != st.poolAddr) { return; }

    if (op == OP_WD_COL_REQ) {
        // Failed withdraw returns pendingWdCol -> colShares, NEVER touches debtShares
        var act = st.activeOp.load();
        if (act.opId == opId && act.kind == OP_KIND_WD_COL) {
            var bal = st.balances.load();
            val ret = act.pendingShares;
            bal.colShares += ret;
            bal.pendingWdCol = bal.pendingWdCol >= ret ? (bal.pendingWdCol - ret) : 0;
            st.balances = bal.toCell();
            st.activeOp = emptyActiveOp().toCell();
            st.save();
        }
        return;
    }

    if (op == OP_WD_SUP_REQ) {
        // Failed withdraw returns pendingWdSup -> supShares, NEVER touches debtShares
        var act = st.activeOp.load();
        if (act.opId == opId && act.kind == OP_KIND_WD_SUP) {
            var bal = st.balances.load();
            val ret = act.pendingShares;
            bal.supShares += ret;
            bal.pendingWdSup = bal.pendingWdSup >= ret ? (bal.pendingWdSup - ret) : 0;
            st.balances = bal.toCell();
            st.activeOp = emptyActiveOp().toCell();
            st.save();
        }
        return;
    }

    if (op == OP_EMERGENCY_EXIT_REQ) {
        // Failed emergency exit returns pendingWd* -> col/supShares, NEVER touches debtShares
        var act = st.activeOp.load();
        if (act.opId == opId && act.kind == OP_KIND_EXIT) {
            var bal = st.balances.load();
            val ret = act.pendingShares;
            if (act.isCol) {
                bal.colShares += ret;
                bal.pendingWdCol = bal.pendingWdCol >= ret ? (bal.pendingWdCol - ret) : 0;
            } else {
                bal.supShares += ret;
                bal.pendingWdSup = bal.pendingWdSup >= ret ? (bal.pendingWdSup - ret) : 0;
            }
            st.balances = bal.toCell();
            st.activeOp = emptyActiveOp().toCell();
            st.save();
        }
        return;
    }

    if (op == OP_BRW_REQ) {
        var act = st.activeOp.load();
        if (act.opId == opId && act.kind == OP_KIND_BRW) {
            var bal = st.balances.load();
            bal.pendingBrwOpId = 0;
            st.balances = bal.toCell();
            st.activeOp = emptyActiveOp().toCell();
            st.save();
        }
        return;
    }

    if (op == OP_REP_SETTLE) {
        // Only sent with RichBounce: rollback debtShares burned
        if (origSlice.remainingBitsCount() >= 384) {
            origSlice.skipBits(256); // ownerHash
            val burned = origSlice.loadUint(128) as uint128;
            var bal = st.balances.load();
            bal.debtShares += burned;
            st.balances = bal.toCell();
            st.save();
        }
        return;
    }

    if (op == OP_LIQ_SETTLE) {
        // Only sent with RichBounce: rollback colShares and debtShares
        if (origSlice.remainingBitsCount() >= 256 + 128 * 5 && origSlice.remainingRefsCount() >= 1) {
            origSlice.skipBits(256); // ownerHash
            val dsb = origSlice.loadUint(128) as uint128;
            origSlice.skipBits(128); // actualRepay
            val seizeCs = origSlice.loadUint(128) as uint128;
            var exS = origSlice.loadRef().beginParse();
            val badDebtShares = exS.loadUint(128) as uint128;
            var bal = st.balances.load();
            bal.colShares += seizeCs;
            bal.debtShares += dsb + badDebtShares;
            st.balances = bal.toCell();
            st.save();
        }
        return;
    }
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty() || body.remainingBitsCount() < 96) {
        return; // Allow plain TON funding top-ups and short text comments
    }
    if (body.preloadUint(32) == 0) {
        return; // Allow standard TON text-comment top-ups (op == 0)
    }
    val op = body.loadUint(32) as uint32;

    // R-1: reject unknown opcodes + enforce calibrated floors BEFORE UserPosStorage.load().
    if (
        op == OP_POS_INIT ||
        op == OP_POS_WITHDRAW_COL ||
        op == OP_POS_WITHDRAW_SUP ||
        op == OP_POS_BORROW ||
        op == OP_POS_ROTATE_ROOT ||
        op == OP_POS_EMERGENCY_EXIT ||
        op == OP_POS_RETRY_RELEASE ||
        op == OP_POS_RECOVER_LOCK ||
        op == OP_CREDIT_SUP ||
        op == OP_CREDIT_COL ||
        op == OP_WD_ACK ||
        op == OP_WD_NACK ||
        op == OP_BRW_COMMIT ||
        op == OP_BRW_NACK ||
        op == OP_BRW_RELEASE ||
        op == OP_REP_EXEC ||
        op == OP_LIQ_EXEC
    ) {
        // recognized
    } else {
        throw 0xffff;
    }
    if (op == OP_POS_INIT) {
        assert(in.valueCoins >= MIN_OP_GAS_POS_INIT) throw ERR_INSUFFICIENT_GAS;
    } else if (
        op == OP_POS_WITHDRAW_COL ||
        op == OP_POS_WITHDRAW_SUP ||
        op == OP_POS_BORROW ||
        op == OP_POS_ROTATE_ROOT ||
        op == OP_POS_EMERGENCY_EXIT
    ) {
        assert(in.valueCoins >= MIN_OP_GAS_USER) throw ERR_INSUFFICIENT_GAS;
    } else if (op == OP_POS_RETRY_RELEASE) {
        assert(in.valueCoins >= MIN_OP_GAS_RETRY) throw ERR_INSUFFICIENT_GAS;
    } else if (op == OP_POS_RECOVER_LOCK) {
        assert(in.valueCoins >= MIN_OP_GAS_REP) throw ERR_INSUFFICIENT_GAS;
    } else if (op == OP_BRW_RELEASE) {
        assert(in.valueCoins >= MIN_OP_GAS_CONFIRM) throw ERR_INSUFFICIENT_GAS;
    } else {
        assert(in.valueCoins >= MIN_OP_GAS_POS_2PC) throw ERR_INSUFFICIENT_GAS;
    }
    if (body.remainingBitsCount() < 64) {
        return;
    }
    val opId = body.loadUint(64) as uint64;

    var st = UserPosStorage.load();

    // --------------------------------------------------------
    // 1. One-time PQ root initialization (from ownerHash only)
    // --------------------------------------------------------
    if (op == OP_POS_INIT) {
        assert(!st.initialized) throw ERR_ALREADY_INITIALIZED;
        val (myWc, _) = parseStdAddress(contract.getAddress());
        val (sWc, sHash) = parseStdAddress(in.senderAddress);
        assert(sWc == myWc && sHash == st.ownerHash) throw ERR_UNAUTHORIZED;
        val xmssRoot = body.loadUint(256) as uint256;
        val pkSeed = body.loadUint(256) as uint256;
        val height = body.loadUint(8) as uint8;
        val networkId = body.loadInt(32) as int32;
        val tep911BackupHash = body.loadUint(256) as uint256;
        assert(height >= 2 && height <= 16) throw ERR_INVALID_PARAM;
        assert(xmssRoot != 0 && pkSeed != 0) throw ERR_INVALID_PARAM;
        st.initialized = true;
        st.pqAuth = PosPqAuth {
            xmssRoot: xmssRoot,
            pkSeed: pkSeed,
            xmssHeight: height,
            networkId: networkId,
            tep911BackupHash: tep911BackupHash,
            slots: emptyFourSlots().toCell(),
            retiredRoots: [],
        }.toCell();
        st.save();
        return;
    }

    // --------------------------------------------------------
    // 2. Pool -> UserPosition 2PC handlers (strict sender check)
    // --------------------------------------------------------
    if (
        op == OP_CREDIT_SUP ||
        op == OP_CREDIT_COL ||
        op == OP_WD_ACK ||
        op == OP_WD_NACK ||
        op == OP_BRW_COMMIT ||
        op == OP_BRW_NACK ||
        op == OP_BRW_RELEASE ||
        op == OP_REP_EXEC ||
        op == OP_LIQ_EXEC
    ) {
        assert(in.senderAddress == st.poolAddr) throw ERR_UNAUTHORIZED;

        if (op == OP_CREDIT_SUP) {
            val shares = body.loadUint(128) as uint128;
            if (body.remainingBitsCount() >= 256) {
                val ownerHash = body.loadUint(256);
                assert(ownerHash == st.ownerHash) throw ERR_UNAUTHORIZED;
            }
            var bal = st.balances.load();
            bal.supShares += shares;
            st.balances = bal.toCell();
            st.save();
            sendToPool(st.poolAddr, packSimpleOpOwner(OP_CREDIT_ACK, opId, st.ownerHash), BounceMode.NoBounce, in.valueCoins);
            return;
        }

        if (op == OP_CREDIT_COL) {
            val shares = body.loadUint(128) as uint128;
            if (body.remainingBitsCount() >= 256) {
                val ownerHash = body.loadUint(256);
                assert(ownerHash == st.ownerHash) throw ERR_UNAUTHORIZED;
            }
            var bal = st.balances.load();
            bal.colShares += shares;
            st.balances = bal.toCell();
            st.save();
            sendToPool(st.poolAddr, packSimpleOpOwner(OP_CREDIT_ACK, opId, st.ownerHash), BounceMode.NoBounce, in.valueCoins);
            return;
        }

        if (op == OP_WD_ACK) {
            val _bodyIsCol = body.loadBool();
            val _bodyShares = body.loadUint(128) as uint128;
            var act = st.activeOp.load();
            if (act.opId == opId && (act.kind == OP_KIND_WD_COL || act.kind == OP_KIND_WD_SUP || act.kind == OP_KIND_EXIT)) {
                var bal = st.balances.load();
                val ret = act.pendingShares;
                if (act.isCol) {
                    bal.pendingWdCol = bal.pendingWdCol >= ret ? (bal.pendingWdCol - ret) : 0;
                } else {
                    bal.pendingWdSup = bal.pendingWdSup >= ret ? (bal.pendingWdSup - ret) : 0;
                }
                st.balances = bal.toCell();
                st.activeOp = emptyActiveOp().toCell();
                st.save();
            }
            return;
        }

        if (op == OP_WD_NACK) {
            // Return pendingWd* -> colShares/supShares. NEVER touches debtShares.
            val _bodyIsCol = body.loadBool();
            val _shares = body.loadUint(128) as uint128;
            var act = st.activeOp.load();
            if (act.opId == opId && (act.kind == OP_KIND_WD_COL || act.kind == OP_KIND_WD_SUP || act.kind == OP_KIND_EXIT)) {
                var bal = st.balances.load();
                val ret = act.pendingShares;
                if (act.isCol) {
                    bal.colShares += ret;
                    bal.pendingWdCol = bal.pendingWdCol >= ret ? (bal.pendingWdCol - ret) : 0;
                } else {
                    bal.supShares += ret;
                    bal.pendingWdSup = bal.pendingWdSup >= ret ? (bal.pendingWdSup - ret) : 0;
                }
                st.balances = bal.toCell();
                st.activeOp = emptyActiveOp().toCell();
                st.save();
            }
            return;
        }

        if (op == OP_BRW_NACK) {
            var act = st.activeOp.load();
            if (act.opId == opId && act.kind == OP_KIND_BRW) {
                var bal = st.balances.load();
                bal.pendingBrwOpId = 0;
                st.balances = bal.toCell();
                st.activeOp = emptyActiveOp().toCell();
                st.save();
            }
            return;
        }

        if (op == OP_BRW_RELEASE) {
            assert((in.valueCoins as int) >= (MIN_OP_GAS_CONFIRM as int)) throw ERR_INSUFFICIENT_GAS;
            // Confirmation from Pool that OP_BRW_RELEASE was processed (idempotent cleanup)
            st.pendingReleaseOps.delete(opId);
            st.save();
            return;
        }

        if (op == OP_BRW_COMMIT) {
            val amount = body.loadUint(128) as uint128;
            val debtSharesMinted = body.loadUint(128) as uint128;
            val maxDebtShares = body.loadUint(128) as uint128;
            if (body.remainingBitsCount() >= 256) {
                val bodyOwnerHash = body.loadUint(256);
                assert(bodyOwnerHash == st.ownerHash) throw ERR_UNAUTHORIZED;
            }
            var snap = body.loadRef().beginParse();
            val colPriceLowWad = snap.loadUint(128);
            val loanPriceHighWad = snap.loadUint(128);
            val lltvWad = snap.loadUint(128);
            val colDecimals = snap.loadUint(8);
            val loanDecimals = snap.loadUint(8);
            val totalBorrow = snap.loadUint(128);
            val totalBorrowShares = snap.loadUint(128);
            val totalCol = snap.loadUint(128);
            val totalColShares = snap.loadUint(128);

            var act = st.activeOp.load();
            if (act.kind != OP_KIND_BRW || act.opId != opId) {
                sendToPool(st.poolAddr, packSimpleOpOwner(OP_BRW_ABORT, opId, st.ownerHash), BounceMode.NoBounce, in.valueCoins);
                return;
            }

            var bal = st.balances.load();
            // Re-check HF_cons >= 1.0 on LIVE colShares (catches concurrent OP_LIQ_EXEC!)
            val newDebtShares = (bal.debtShares as int) + (debtSharesMinted as int);
            val colAmt = toAssetsFloor(bal.colShares as int, totalCol, totalColShares);
            val debtAmt = toAssetsCeil(newDebtShares, totalBorrow, totalBorrowShares);
            val colValWad = valueInWad(colAmt, colPriceLowWad, colDecimals);
            val debtValWad = valueInWad(debtAmt, loanPriceHighWad, loanDecimals);
            val hfWad = computeHealthFactorWad(colValWad, debtValWad, lltvWad);
            val slippageOk = (maxDebtShares == 0) || (debtSharesMinted <= maxDebtShares);

            if (hfWad < WAD || !slippageOk) {
                bal.pendingBrwOpId = 0;
                st.balances = bal.toCell();
                st.activeOp = emptyActiveOp().toCell();
                st.save();
                sendToPool(st.poolAddr, packSimpleOpOwner(OP_BRW_ABORT, opId, st.ownerHash), BounceMode.NoBounce, in.valueCoins);
                return;
            }

            // Commit debt & save pendingReleaseOps BEFORE sending OP_BRW_RELEASE
            bal.debtShares = newDebtShares as uint128;
            bal.pendingBrwOpId = 0;
            st.balances = bal.toCell();
            st.pendingReleaseOps.set(opId, PendingReleaseEntry {
                recipientHash: act.pendingRecipientHash,
                amount: amount,
                debtShares: debtSharesMinted,
            });
            st.activeOp = emptyActiveOp().toCell();
            st.save();
            val opKey = processedOpKey(st.ownerHash, opId);
            sendToPool(st.poolAddr, packSimpleOpOwnerKey(OP_BRW_RELEASE, opId, st.ownerHash, opKey), BounceMode.RichBounce, in.valueCoins);
            return;
        }

        if (op == OP_REP_EXEC) {
            // LOCK-INDEPENDENT: ignores activeOp
            val payAmount = body.loadUint(128) as int;
            val totalBorrow = body.loadUint(128);
            val totalBorrowShares = body.loadUint(128);
            var bal = st.balances.load();
            var burned = 0;
            var actualPay = 0;
            var excess = payAmount;
            if (bal.debtShares > 0 && payAmount > 0) {
                val fullDebt = toAssetsCeil(bal.debtShares as int, totalBorrow, totalBorrowShares);
                if (payAmount >= fullDebt) {
                    burned = bal.debtShares as int;
                    actualPay = fullDebt;
                    excess = payAmount - fullDebt;
                    bal.debtShares = 0;
                } else {
                    burned = minInt(bal.debtShares as int, toSharesFloor(payAmount, totalBorrow, totalBorrowShares));
                    actualPay = payAmount;
                    excess = 0;
                    bal.debtShares = ((bal.debtShares as int) - burned) as uint128;
                }
                st.balances = bal.toCell();
                st.save();
            }
            val opKey = processedOpKey(st.ownerHash, opId);
            val settle = beginCell()
                .storeUint(OP_REP_SETTLE, 32)
                .storeUint(opId, 64)
                .storeUint(st.ownerHash, 256)
                .storeUint(burned as uint128, 128)
                .storeUint(actualPay as uint128, 128)
                .storeUint(excess as uint128, 128)
                .storeUint(opKey, 256)
                .endCell();
            sendToPool(st.poolAddr, settle, BounceMode.RichBounce, in.valueCoins);
            return;
        }

        if (op == OP_LIQ_EXEC) {
            // LOCK-INDEPENDENT: ignores activeOp
            val payAmount = body.loadUint(128) as int;
            val minSeize = body.loadUint(128) as int;
            if (body.remainingBitsCount() >= 256) {
                val targetOwnerHash = body.loadUint(256);
                assert(targetOwnerHash == st.ownerHash) throw ERR_UNAUTHORIZED;
            }
            var pSlice = body.loadRef().beginParse();
            val colPriceLowWad = pSlice.loadUint(128);
            val loanPriceHighWad = pSlice.loadUint(128);
            val lltvWad = pSlice.loadUint(128);
            val hfTargetWad = pSlice.loadUint(128);
            val hfCritWad = pSlice.loadUint(128);
            val lifMinWad = pSlice.loadUint(128);
            val lifMaxWad = pSlice.loadUint(128);
            var exSlice = pSlice.loadRef().beginParse();
            val epsilonWad = exSlice.loadUint(128);
            val phiLiqWad = exSlice.loadUint(128);
            val dustLoanUnits = exSlice.loadUint(128);
            val colDecimals = exSlice.loadUint(8);
            val loanDecimals = exSlice.loadUint(8);
            var sSlice = body.loadRef().beginParse();
            val totalBorrow = sSlice.loadUint(128);
            val totalBorrowShares = sSlice.loadUint(128);
            val totalCol = sSlice.loadUint(128);
            val totalColShares = sSlice.loadUint(128);

            var bal = st.balances.load();
            var dsb = 0;
            var actualRepay = 0;
            var seizeCs = 0;
            var seizeAmt = 0;
            var refundAmt = payAmount;
            var badDebtShares = 0;
            var feeCol = 0;

            if (bal.debtShares > 0 && payAmount > 0) {
                val actualColShares = bal.colShares as int;
                val effectiveColShares = actualColShares + (bal.pendingWdCol as int);
                val colAmt = toAssetsFloor(effectiveColShares, totalCol, totalColShares);
                val actualColAmt = toAssetsFloor(actualColShares, totalCol, totalColShares);
                val debtAmt = toAssetsCeil(bal.debtShares as int, totalBorrow, totalBorrowShares);
                val colValWad = valueInWad(colAmt, colPriceLowWad, colDecimals);
                val debtValWad = valueInWad(debtAmt, loanPriceHighWad, loanDecimals);
                val hfWad = computeHealthFactorWad(colValWad, debtValWad, lltvWad);

                if (hfWad < WAD) {
                    if (bal.pendingWdCol == 0 && colAmt == 0 && minSeize == 0) {
                        // Zombie 0-asset collateral debt: seize any dust shares, refund payer, socialize debt
                        seizeCs = actualColShares;
                        seizeAmt = colAmt;
                        refundAmt = payAmount;
                        badDebtShares = bal.debtShares as int;
                        bal.colShares = 0;
                        bal.debtShares = 0;
                        st.balances = bal.toCell();
                        st.save();
                    } else {
                        val dustValWad = valueInWad(dustLoanUnits, loanPriceHighWad, loanDecimals);
                        val (targetRepayValWad, isFullClose, lifWad) = computeExactToTargetRepay(
                            colValWad, debtValWad, hfWad, lltvWad, hfTargetWad,
                            hfCritWad, lifMinWad, lifMaxWad, epsilonWad, dustValWad
                        );
                        val loanScale = pow10(loanDecimals);
                        val colScale = pow10(colDecimals);
                        val targetRepayAmt = mulDivCeil(targetRepayValWad, loanScale, loanPriceHighWad);
                        var candRepay = minInt(minInt(debtAmt, payAmount), targetRepayAmt);
                        val maxDebtPaidByCol = mulDivCeil(
                            mulDivFloor(colValWad, WAD, lifWad),
                            loanScale,
                            loanPriceHighWad
                        );
                        val actualColValWad = valueInWad(actualColAmt, colPriceLowWad, colDecimals);
                        val maxDebtPaidByActualCol = mulDivCeil(
                            mulDivFloor(actualColValWad, WAD, lifWad),
                            loanScale,
                            loanPriceHighWad
                        );
                        if (candRepay > maxDebtPaidByActualCol) {
                            candRepay = maxDebtPaidByActualCol;
                        }
                        val repayValWad0 = valueInWad(candRepay, loanPriceHighWad, loanDecimals);
                        val seizeValWad0 = mulDivFloor(repayValWad0, lifWad, WAD);
                        var candSeizeAmt = mulDivFloor(seizeValWad0, colScale, colPriceLowWad);
                        var candSeizeCs = toSharesCeil(candSeizeAmt, totalCol, totalColShares);

                        // Insolvency dust fix: cap actual seizure strictly at bal.colShares (never pendingWdCol)
                        if (candSeizeAmt >= colAmt || candSeizeCs >= effectiveColShares || candSeizeCs > actualColShares) {
                            candSeizeCs = actualColShares;
                            candSeizeAmt = actualColAmt;
                            if (candRepay > maxDebtPaidByCol) {
                                candRepay = maxDebtPaidByCol;
                            }
                            if (candRepay > maxDebtPaidByActualCol) {
                                candRepay = maxDebtPaidByActualCol;
                            }
                        }

                        if (candSeizeAmt >= minSeize && candRepay > 0) {
                            actualRepay = candRepay;
                            seizeAmt = candSeizeAmt;
                            seizeCs = candSeizeCs;
                            if (isFullClose && actualRepay >= debtAmt) {
                                dsb = bal.debtShares as int;
                            } else {
                                dsb = minInt(bal.debtShares as int, toSharesFloor(actualRepay, totalBorrow, totalBorrowShares));
                            }
                            val repayValWad = valueInWad(actualRepay, loanPriceHighWad, loanDecimals);
                            val repayInCol = mulDivFloor(repayValWad, colScale, colPriceLowWad);
                            val bonusCol = seizeAmt > repayInCol ? (seizeAmt - repayInCol) : 0;
                            feeCol = mulDivFloor(bonusCol, phiLiqWad, WAD);

                            bal.colShares = ((bal.colShares as int) - seizeCs) as uint128;
                            bal.debtShares = ((bal.debtShares as int) - dsb) as uint128;

                            // Trigger 2-Tier Bad Debt Shield only when zero collateral AND no pending withdrawal
                            if (bal.colShares == 0 && bal.pendingWdCol == 0 && bal.debtShares > 0) {
                                badDebtShares = bal.debtShares as int;
                                bal.debtShares = 0;
                            }
                            refundAmt = payAmount - actualRepay;
                            st.balances = bal.toCell();
                            st.save();
                        }
                    }
                }
            }

            // Pack OP_LIQ_SETTLE (root: 32+64+256+128*5 = 992 bits; ref: badDebtShares + feeCol + opKey = 512 bits)
            val settleExtra = beginCell()
                .storeUint(badDebtShares as uint128, 128)
                .storeUint(feeCol as uint128, 128)
                .storeUint(processedOpKey(st.ownerHash, opId), 256)
                .endCell();
            val settle = beginCell()
                .storeUint(OP_LIQ_SETTLE, 32)
                .storeUint(opId, 64)
                .storeUint(st.ownerHash, 256)
                .storeUint(dsb as uint128, 128)
                .storeUint(actualRepay as uint128, 128)
                .storeUint(seizeCs as uint128, 128)
                .storeUint(seizeAmt as uint128, 128)
                .storeUint(refundAmt as uint128, 128)
                .storeRef(settleExtra)
                .endCell();
            sendToPool(st.poolAddr, settle, BounceMode.RichBounce, in.valueCoins);
            return;
        }
    }

    // --------------------------------------------------------
    // 3. Permissionless recovery / retry actions
    // --------------------------------------------------------
    if (op == OP_POS_RETRY_RELEASE) {
        assert((in.valueCoins as int) >= (MIN_OP_GAS_RETRY as int)) throw ERR_INSUFFICIENT_GAS;
        val targetOpId = body.loadUint(64) as uint64;
        val lookup = st.pendingReleaseOps.get(targetOpId);
        assert(lookup.isFound) throw ERR_DUPLICATE_OP;
        val opKey = processedOpKey(st.ownerHash, targetOpId);
        sendToPool(st.poolAddr, packSimpleOpOwnerKey(OP_BRW_RELEASE, targetOpId, st.ownerHash, opKey), BounceMode.RichBounce, in.valueCoins);
        return;
    }

    if (op == OP_POS_RECOVER_LOCK) {
        assert((in.valueCoins as int) >= (MIN_OP_GAS_REP as int)) throw ERR_INSUFFICIENT_GAS;
        var act = st.activeOp.load();
        assert(act.kind != OP_KIND_NONE) throw ERR_DUPLICATE_OP;
        assert(blockchain.now() >= (act.deadline as int)) throw ERR_LOCK_NOT_EXPIRED;
        val expiredOpId = act.opId;
        var bal = st.balances.load();
        // Do NOT blindly re-mint colShares/supShares — Pool moves escrow_out to quarantine!
        if (act.kind == OP_KIND_WD_COL) {
            bal.pendingWdCol = bal.pendingWdCol >= act.pendingShares ? (bal.pendingWdCol - act.pendingShares) : 0;
        } else if (act.kind == OP_KIND_WD_SUP) {
            bal.pendingWdSup = bal.pendingWdSup >= act.pendingShares ? (bal.pendingWdSup - act.pendingShares) : 0;
        } else if (act.kind == OP_KIND_EXIT) {
            if (act.isCol) {
                bal.pendingWdCol = bal.pendingWdCol >= act.pendingShares ? (bal.pendingWdCol - act.pendingShares) : 0;
            } else {
                bal.pendingWdSup = bal.pendingWdSup >= act.pendingShares ? (bal.pendingWdSup - act.pendingShares) : 0;
            }
        } else if (act.kind == OP_KIND_BRW) {
            bal.pendingBrwOpId = 0;
        }
        st.balances = bal.toCell();
        st.activeOp = emptyActiveOp().toCell();
        st.save();
        sendToPool(st.poolAddr, packSimpleOpOwner(OP_LOCK_EXPIRED_NOTIFY, expiredOpId, st.ownerHash), BounceMode.NoBounce, in.valueCoins);
        return;
    }

    // --------------------------------------------------------
    // 4. Mandatory Full-PQ WOTS+C-256 user actions
    // --------------------------------------------------------
    if (op == OP_POS_ROTATE_ROOT) {
        val newXmssRoot = body.loadUint(256) as uint256;
        val newPkSeed = body.loadUint(256) as uint256;
        val newHeight = body.loadUint(8) as uint8;
        val newTep911Hash = body.loadUint(256) as uint256;
        val leafIdx = body.loadUint(32) as uint32;
        val validUntil = body.loadUint(32) as uint32;
        val sigCell = body.loadRef();
        assert(newHeight >= 2 && newHeight <= 16) throw ERR_INVALID_PARAM;
        assert(newXmssRoot != 0 && newPkSeed != 0) throw ERR_INVALID_PARAM;
        val prevPq = st.pqAuth.load();
        // M-2: never rotate to the current root or any previously retired root.
        assert(newXmssRoot != prevPq.xmssRoot) throw ERR_INVALID_PARAM;
        assert(!prevPq.retiredRoots.exists(newXmssRoot)) throw ERR_INVALID_PARAM;
        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(op, 32)
                .storeUint(opId, 64)
                .storeUint(newXmssRoot, 256)
                .storeUint(newPkSeed, 256)
                .storeUint(newHeight, 8)
                .storeUint(newTep911Hash, 256)
        );
        verifyAndConsumePq(mutate st, leafIdx, validUntil, payloadHash, sigCell);
        var retired = prevPq.retiredRoots;
        retired.set(prevPq.xmssRoot, true);
        st.pqAuth = PosPqAuth {
            xmssRoot: newXmssRoot,
            pkSeed: newPkSeed,
            xmssHeight: newHeight,
            networkId: prevPq.networkId,
            tep911BackupHash: newTep911Hash,
            slots: emptyFourSlots().toCell(),
            retiredRoots: retired,
        }.toCell();
        st.save();
        return;
    }

    if (op == OP_POS_WITHDRAW_COL || op == OP_POS_WITHDRAW_SUP) {
        assert(in.valueCoins >= MIN_OP_GAS_USER) throw ERR_INSUFFICIENT_GAS;
        val act0 = st.activeOp.load();
        assert(act0.kind == OP_KIND_NONE) throw ERR_POSITION_LOCKED;
        val shares = body.loadUint(128) as uint128;
        val recipient = body.loadAddress();
        val minAssetsOut = body.loadUint(128) as uint128;
        val leafIdx = body.loadUint(32) as uint32;
        val validUntil = body.loadUint(32) as uint32;
        val sigCell = body.loadRef();
        val isCol = op == OP_POS_WITHDRAW_COL;
        val oracleProof: cell? = isCol ? body.loadMaybeRef() : null;
        assert(shares > 0) throw ERR_ZERO_AMOUNT;
        var bal = st.balances.load();
        if (isCol) {
            assert(bal.colShares >= shares) throw ERR_INSUFFICIENT_SHARES;
        } else {
            assert(bal.supShares >= shares) throw ERR_INSUFFICIENT_SHARES;
        }
        val (recWc, recHash) = parseStdAddress(recipient);
        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(op, 32)
                .storeUint(opId, 64)
                .storeUint(shares, 128)
                .storeInt(recWc, 8)
                .storeUint(recHash, 256)
                .storeUint(minAssetsOut, 128)
        );
        // Verify PQ & consume leaf BEFORE mutating balances or sending outbound
        verifyAndConsumePq(mutate st, leafIdx, validUntil, payloadHash, sigCell);

        if (isCol) {
            bal.colShares -= shares;
            bal.pendingWdCol += shares;
        } else {
            bal.supShares -= shares;
            bal.pendingWdSup += shares;
        }
        st.balances = bal.toCell();
        st.activeOp = PosActiveOp {
            opId: opId,
            kind: isCol ? OP_KIND_WD_COL : OP_KIND_WD_SUP,
            deadline: (blockchain.now() + DEFAULT_T_LOCK_SEC) as uint32,
            pendingRecipientHash: recHash,
            pendingAmount: minAssetsOut,
            pendingShares: shares,
            isCol: isCol,
            hasPending: true,
        }.toCell();
        st.save();

        val reqBody = packWdOrExitReq(
            isCol ? OP_WD_COL_REQ : OP_WD_SUP_REQ,
            opId,
            st.ownerHash,
            isCol,
            shares,
            bal.colShares,
            bal.debtShares,
            recipient,
            minAssetsOut,
            oracleProof
        );
        sendToPool(st.poolAddr, reqBody, BounceMode.RichBounce, in.valueCoins);
        return;
    }

    if (op == OP_POS_EMERGENCY_EXIT) {
        assert(in.valueCoins >= MIN_OP_GAS_USER) throw ERR_INSUFFICIENT_GAS;
        val act0 = st.activeOp.load();
        assert(act0.kind == OP_KIND_NONE) throw ERR_POSITION_LOCKED;
        val isCol = body.loadBool();
        val shares = body.loadUint(128) as uint128;
        val recipient = body.loadAddress();
        val minAssetsOut = body.loadUint(128) as uint128;
        val leafIdx = body.loadUint(32) as uint32;
        val validUntil = body.loadUint(32) as uint32;
        val sigCell = body.loadRef();
        val oracleProof = body.loadMaybeRef();
        assert(shares > 0) throw ERR_ZERO_AMOUNT;
        var bal = st.balances.load();
        if (isCol) {
            assert(bal.colShares >= shares) throw ERR_INSUFFICIENT_SHARES;
        } else {
            assert(bal.supShares >= shares) throw ERR_INSUFFICIENT_SHARES;
        }
        val (recWc, recHash) = parseStdAddress(recipient);
        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(op, 32)
                .storeUint(opId, 64)
                .storeUint(isCol ? 1 : 0, 8)
                .storeUint(shares, 128)
                .storeInt(recWc, 8)
                .storeUint(recHash, 256)
                .storeUint(minAssetsOut, 128)
        );
        verifyAndConsumePq(mutate st, leafIdx, validUntil, payloadHash, sigCell);

        if (isCol) {
            bal.colShares -= shares;
            bal.pendingWdCol += shares;
        } else {
            bal.supShares -= shares;
            bal.pendingWdSup += shares;
        }
        st.balances = bal.toCell();
        st.activeOp = PosActiveOp {
            opId: opId,
            kind: OP_KIND_EXIT,
            deadline: (blockchain.now() + DEFAULT_T_LOCK_SEC) as uint32,
            pendingRecipientHash: recHash,
            pendingAmount: minAssetsOut,
            pendingShares: shares,
            isCol: isCol,
            hasPending: true,
        }.toCell();
        st.save();

        val reqBody = packWdOrExitReq(
            OP_EMERGENCY_EXIT_REQ,
            opId,
            st.ownerHash,
            isCol,
            shares,
            bal.colShares,
            bal.debtShares,
            recipient,
            minAssetsOut,
            oracleProof
        );
        sendToPool(st.poolAddr, reqBody, BounceMode.RichBounce, in.valueCoins);
        return;
    }

    if (op == OP_POS_BORROW) {
        assert(in.valueCoins >= MIN_OP_GAS_USER) throw ERR_INSUFFICIENT_GAS;
        val act0 = st.activeOp.load();
        assert(act0.kind == OP_KIND_NONE) throw ERR_POSITION_LOCKED;
        val amount = body.loadUint(128) as uint128;
        val recipient = body.loadAddress();
        val maxDebtShares = body.loadUint(128) as uint128;
        val leafIdx = body.loadUint(32) as uint32;
        val validUntil = body.loadUint(32) as uint32;
        val sigCell = body.loadRef();
        val oracleProof = body.loadRef();
        assert(amount > 0) throw ERR_ZERO_AMOUNT;
        val (recWc, recHash) = parseStdAddress(recipient);
        val payloadHash = sha256_1b_u(
            beginCell()
                .storeUint(op, 32)
                .storeUint(opId, 64)
                .storeUint(amount, 128)
                .storeInt(recWc, 8)
                .storeUint(recHash, 256)
                .storeUint(maxDebtShares, 128)
        );
        verifyAndConsumePq(mutate st, leafIdx, validUntil, payloadHash, sigCell);

        var bal = st.balances.load();
        bal.pendingBrwOpId = opId;
        st.balances = bal.toCell();
        st.activeOp = PosActiveOp {
            opId: opId,
            kind: OP_KIND_BRW,
            deadline: (blockchain.now() + DEFAULT_T_LOCK_SEC) as uint32,
            pendingRecipientHash: recHash,
            pendingAmount: amount,
            pendingShares: 0,
            isCol: false,
            hasPending: true,
        }.toCell();
        st.save();

        val reqBody = packBorrowReq(
            opId,
            st.ownerHash,
            amount,
            bal.colShares,
            bal.debtShares,
            recipient,
            maxDebtShares,
            oracleProof
        );
        sendToPool(st.poolAddr, reqBody, BounceMode.RichBounce, in.valueCoins);
        return;
    }

    throw 0xffff;
}

// ============================================================
// Get-Methods
// ============================================================

get fun getPositionState(): (bool, address, uint256, uint128, uint128, uint128, uint128, uint128, uint64, uint8, uint32) {
    val st = UserPosStorage.load();
    val bal = st.balances.load();
    val act = st.activeOp.load();
    return (
        st.initialized,
        st.poolAddr,
        st.ownerHash,
        bal.supShares,
        bal.colShares,
        bal.debtShares,
        bal.pendingWdCol,
        bal.pendingWdSup,
        act.opId,
        act.kind,
        act.deadline
    );
}

get fun getPqState(): (uint256, uint256, uint8, int32, uint256, uint16, uint64, uint16, uint64, uint16, uint64, uint16, uint64) {
    val st = UserPosStorage.load();
    val pq = st.pqAuth.load();
    val slots = pq.slots.load();
    return (
        pq.xmssRoot,
        pq.pkSeed,
        pq.xmssHeight,
        pq.networkId,
        pq.tep911BackupHash,
        slots.s0.nextLeaf,
        slots.s0.bitmap,
        slots.s1.nextLeaf,
        slots.s1.bitmap,
        slots.s2.nextLeaf,
        slots.s2.bitmap,
        slots.s3.nextLeaf,
        slots.s3.bitmap
    );
}

get fun getPendingReleaseCount(): int {
    val st = UserPosStorage.load();
    var count = 0;
    var cur = st.pendingReleaseOps.findFirst();
    while (cur.isFound) {
        count += 1;
        cur = st.pendingReleaseOps.iterateNext(cur);
    }
    return count;
}
