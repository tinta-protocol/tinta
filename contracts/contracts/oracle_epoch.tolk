tolk 1.5

import "common/opcodes"
import "common/wotsc256"

// ============================================================
// Aegis TON-PQ: OracleEpochVerifier
// k-of-m WOTS+C-256 quorum verifier advancing epoch_price_root
// strictly monotonically and pushing updates to registered pools.
// ============================================================

const POOL_PUSH_GAS: coins = 25000000; // 0.025 TON per registered/inline pool push

// OP_ORACLE_ROTATE_SIGNER sub-actions (authorized strictly from guardianAddr)
const ORACLE_ADMIN_SET_SIGNER: uint8    = 0;
const ORACLE_ADMIN_REMOVE_SIGNER: uint8 = 1;
const ORACLE_ADMIN_SET_THRESHOLD: uint8 = 2;
const ORACLE_ADMIN_SET_POOL: uint8      = 3;
const ORACLE_ADMIN_SET_GUARDIAN: uint8  = 4;

struct SignerRecord {
    xmssRoot: uint256
    pkSeed: uint256
    height: uint8
    slots: Cell<FourSlots>
}

struct OracleStorage {
    guardianAddr: address
    networkId: int32
    threshold: uint8
    signerCount: uint8
    epochId: uint64
    epochTs: uint32
    epochPriceRoot: uint256
    signers: map<uint8, Cell<SignerRecord>>
    pools: map<uint8, address>
    retiredRoots: map<uint256, bool>
}

fun OracleStorage.load(): OracleStorage {
    return OracleStorage.fromCell(contract.getData());
}

fun OracleStorage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun computeOracleEpochPayloadHash(epochId: uint64, epochTs: uint32, epochPriceRoot: uint256): uint256 {
    return sha256_1b_u(
        beginCell()
            .storeUint(DOM_ORACLE, 64)
            .storeUint(epochId, 64)
            .storeUint(epochTs, 32)
            .storeUint(epochPriceRoot, 256)
    );
}

@inline
fun computeOracleEpochInlinePayloadHash(
    epochId: uint64,
    epochTs: uint32,
    epochPriceRoot: uint256,
    inlinePoolCellHash: uint256
): uint256 {
    return sha256_1b_u(
        beginCell()
            .storeUint(DOM_ORACLE, 64)
            .storeUint(epochId, 64)
            .storeUint(epochTs, 32)
            .storeUint(epochPriceRoot, 256)
            .storeUint(inlinePoolCellHash, 256)
    );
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
fun pushEpochToPool(poolAddr: address, opId: uint64, epochId: uint64, epochTs: uint32, epochPriceRoot: uint256) {
    val body = beginCell()
        .storeUint(OP_POOL_UPDATE_ORACLE_ROOT, 32)
        .storeUint(opId, 64)
        .storeUint(epochId, 64)
        .storeUint(epochTs, 32)
        .storeUint(epochPriceRoot, 256)
        .endCell();
    val msg = createMessage({
        bounce: BounceMode.NoBounce,
        value: POOL_PUSH_GAS,
        dest: poolAddr,
        body,
    });
    msg.send(SEND_MODE_REGULAR | SEND_MODE_BOUNCE_ON_ACTION_FAIL);
}

fun onExternalMessage(inMsg: slice) {
    // Reject ALL external messages unconditionally before acceptExternalMessage()
    throw ERR_EXTERNAL_FORBIDDEN;
}

fun onBouncedMessage(in: InMessageBounced) {
    // Oracle pushes are NoBounce; ignore any unexpected bounced funds cleanly.
    return;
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
    if (op != OP_ORACLE_UPDATE_EPOCH && op != OP_ORACLE_ROTATE_SIGNER) {
        throw 0xffff;
    }
    if (op == OP_ORACLE_UPDATE_EPOCH) {
        assert(in.valueCoins >= MIN_OP_GAS_ORACLE_BASE) throw ERR_INSUFFICIENT_GAS;
    } else {
        assert(in.valueCoins >= MIN_OP_GAS_ORACLE_ADMIN) throw ERR_INSUFFICIENT_GAS;
    }
    if (body.remainingBitsCount() < 64) {
        return;
    }
    val opId = body.loadUint(64) as uint64;

    // H-1: reject zero/dust-value WOTS spam before Storage.load()/verifyWotsC256.
    // Empty-body plain TON top-ups already returned above and remain free.
    if (op == OP_ORACLE_UPDATE_EPOCH) {
        // Fixed prefix after 96-bit header: newEpoch(64) + epochTs(32) + root(256) + sigCount(8)
        if (body.remainingBitsCount() < 64 + 32 + 256 + 8) {
            throw ERR_INVALID_PARAM;
        }
        var gasView = body;
        gasView.skipBits(64 + 32 + 256);
        val sigCount = gasView.loadUint(8) as int;
        assert(sigCount <= 32) throw ERR_INVALID_PARAM;
        assert(
            (in.valueCoins as int) >= (MIN_OP_GAS_ORACLE_BASE as int) + sigCount * (MIN_OP_GAS_WOTS_PER_SIG as int)
        ) throw ERR_INSUFFICIENT_GAS;
    }

    var st = OracleStorage.load();

    if (op == OP_ORACLE_UPDATE_EPOCH) {
        val newEpoch = body.loadUint(64) as uint64;
        val epochTs = body.loadUint(32) as uint32;
        val epochPriceRoot = body.loadUint(256);
        val sigCount = body.loadUint(8) as uint8;
        val hasInlinePools = body.loadBool();
        var sigListSlice = body.loadRef().beginParse();
        var inlinePoolCell: cell? = hasInlinePools ? body.loadRef() : null;
        body.assertEnd();

        val nowTs = blockchain.now();
        assert(newEpoch > st.epochId) throw ERR_ORACLE_EPOCH_OLD;
        assert(sigCount <= 32) throw ERR_INVALID_PARAM;
        assert((epochTs as int) >= (st.epochTs as int)) throw ERR_ORACLE_EPOCH_OLD;
        assert((epochTs as int) <= nowTs + 5) throw ERR_ORACLE_STALE;
        assert(st.threshold >= 1 && sigCount >= st.threshold) throw ERR_PQ_QUORUM_INSUFFICIENT;

        val (wc, addrHash) = parseStdAddress(contract.getAddress());
        val payloadHash = hasInlinePools
            ? computeOracleEpochInlinePayloadHash(newEpoch, epochTs, epochPriceRoot, inlinePoolCell!.hash())
            : computeOracleEpochPayloadHash(newEpoch, epochTs, epochPriceRoot);

        // Verify distinct valid signers >= threshold & consume every leaf BEFORE state commit / outbound sends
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

            // Duplicate signer check (1 << 0..255 fits in signed 257-bit TVM int)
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

        // Bound pushed-pool fan-out (registered + inline <= 32) before state commit/outbound sends
        var inlineCount = 0;
        if (inlinePoolCell != null) {
            var icSlice = inlinePoolCell!.beginParse();
            var icMore = true;
            while (icMore) {
                val _poolAddr = icSlice.loadAddress();
                inlineCount += 1;
                assert(inlineCount <= 32) throw ERR_INVALID_PARAM;
                if (icSlice.remainingRefsCount() > 0) {
                    icSlice = icSlice.loadRef().beginParse();
                } else {
                    icSlice.assertEnd();
                    icMore = false;
                }
            }
        }
        var registeredCount = 0;
        var countEntry = st.pools.findFirst();
        while (countEntry.isFound) {
            registeredCount += 1;
            countEntry = st.pools.iterateNext(countEntry);
        }
        assert(registeredCount + inlineCount <= 32) throw ERR_INVALID_PARAM;
        assert(
            (in.valueCoins as int)
                >= (MIN_OP_GAS_ORACLE_BASE as int)
                    + (sigCount as int) * (MIN_OP_GAS_WOTS_PER_SIG as int)
                    + (registeredCount + inlineCount) * (POOL_PUSH_GAS as int)
        ) throw ERR_INSUFFICIENT_GAS;

        // Commit new epoch state and consumed signer leaves BEFORE sending any outbound messages
        st.epochId = newEpoch;
        st.epochTs = epochTs;
        st.epochPriceRoot = epochPriceRoot;
        st.save();

        reservePreFunded(in.valueCoins);

        // Push verified epoch root to all registered pools
        var entry = st.pools.findFirst();
        while (entry.isFound) {
            val poolAddr = entry.loadValue();
            pushEpochToPool(poolAddr, opId, newEpoch, epochTs, epochPriceRoot);
            entry = st.pools.iterateNext(entry);
        }

        // Optional inline pool push list
        if (inlinePoolCell != null) {
            var pSlice = inlinePoolCell!.beginParse();
            var more = true;
            while (more) {
                val poolAddr = pSlice.loadAddress();
                pushEpochToPool(poolAddr, opId, newEpoch, epochTs, epochPriceRoot);
                if (pSlice.remainingRefsCount() > 0) {
                    pSlice = pSlice.loadRef().beginParse();
                } else {
                    more = false;
                }
            }
        }

        // Refund excess gas above reserve back to sender
        val excess = createMessage({
            bounce: BounceMode.NoBounce,
            value: 0,
            dest: in.senderAddress,
        });
        excess.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
        return;
    }

    if (op == OP_ORACLE_ROTATE_SIGNER) {
        assert(in.senderAddress == st.guardianAddr) throw ERR_UNAUTHORIZED;
        val subAction = body.loadUint(8) as uint8;

        if (subAction == ORACLE_ADMIN_SET_SIGNER) {
            val signerId = body.loadUint(8) as uint8;
            val xmssRoot = body.loadUint(256);
            val pkSeed = body.loadUint(256);
            val height = body.loadUint(8) as uint8;
            assert(height >= 2 && height <= 16) throw ERR_INVALID_PARAM;
            assert(xmssRoot != 0 && pkSeed != 0) throw ERR_INVALID_PARAM;
            // Reject any previously registered/retired root, even under a different signerId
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
            st.save();
        } else if (subAction == ORACLE_ADMIN_REMOVE_SIGNER) {
            val signerId = body.loadUint(8) as uint8;
            val found = st.signers.get(signerId);
            assert(found.isFound) throw ERR_INVALID_PARAM;
            val prev = found.loadValue().load();
            assert(st.signerCount > st.threshold) throw ERR_INVALID_PARAM;
            st.retiredRoots.set(prev.xmssRoot, true);
            st.signers.delete(signerId);
            st.signerCount -= 1;
            st.save();
        } else if (subAction == ORACLE_ADMIN_SET_THRESHOLD) {
            val newThreshold = body.loadUint(8) as uint8;
            val minAllowed: int = st.signerCount >= 2 ? 2 : 1;
            assert((newThreshold as int) >= minAllowed && newThreshold <= st.signerCount) throw ERR_INVALID_PARAM;
            st.threshold = newThreshold;
            st.save();
        } else if (subAction == ORACLE_ADMIN_SET_POOL) {
            val marketId = body.loadUint(8) as uint8;
            val hasAddr = body.loadBool();
            if (hasAddr) {
                val poolAddr = body.loadAddress();
                st.pools.set(marketId, poolAddr);
            } else {
                st.pools.delete(marketId);
            }
            st.save();
        } else if (subAction == ORACLE_ADMIN_SET_GUARDIAN) {
            val newGuardian = body.loadAddress();
            st.guardianAddr = newGuardian;
            st.save();
        } else {
            throw ERR_INVALID_PARAM;
        }

        reservePreFunded(in.valueCoins);
        val excess = createMessage({
            bounce: BounceMode.NoBounce,
            value: 0,
            dest: in.senderAddress,
        });
        excess.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
        return;
    }

    throw 0xffff;
}

// ============================================================
// Get-Methods
// ============================================================

get fun getEpochState(): (uint64, uint32, uint256, uint8, uint8) {
    val st = OracleStorage.load();
    return (st.epochId, st.epochTs, st.epochPriceRoot, st.threshold, st.signerCount);
}

get fun getSignerInfo(signerId: uint8): (bool, uint256, uint256, uint8, Cell<FourSlots>?) {
    val st = OracleStorage.load();
    val res = st.signers.get(signerId);
    if (!res.isFound) {
        return (false, 0, 0, 0, null);
    }
    val rec = res.loadValue().load();
    return (true, rec.xmssRoot, rec.pkSeed, rec.height, rec.slots);
}

get fun getThreshold(): uint8 {
    return OracleStorage.load().threshold;
}

get fun getRegisteredPool(marketId: uint8): address? {
    val st = OracleStorage.load();
    val res = st.pools.get(marketId);
    if (!res.isFound) {
        return null;
    }
    return res.loadValue();
}

get fun getGuardianAddress(): address {
    return OracleStorage.load().guardianAddr;
}
