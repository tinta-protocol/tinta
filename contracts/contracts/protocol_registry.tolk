tolk 1.5

import "common/opcodes"

// ============================================================
// Aegis TON-PQ: Immutable ProtocolRegistry (V1 -> V2)
//   - ZERO SETCODE / zero fund custody / Basechain (wc=0) only
//   - Governed strictly by guardianAddr (GuardianTimelock)
//   - Append-only immutable market version entries keyed by (marketId, version)
//   - Status enum (uint8): 0 = ACTIVE, 1 = SUNSET, 2 = DEPRECATED
//   - Preserves pre-funded TON balance; only mode-64 excess is returned
// ============================================================

const PROTOCOL_VERSION: uint32 = 2;
const DEFAULT_MIN_CLIENT_VERSION: uint32 = 1;

const REG_STATUS_ACTIVE: uint8     = 0;
const REG_STATUS_SUNSET: uint8     = 1;
const REG_STATUS_DEPRECATED: uint8 = 2;

struct MarketVersionEntry {
    poolAddr: address
    status: uint8
    hasSuccessor: bool
    successorAddr: address
    codeHash: uint256
    deployedAt: uint32
    migrationDeadline: uint32
}

struct LatestMarketEntry {
    activeVersion: uint16
    sunsetVersion: uint16
    hasSunset: bool
    migrationDeadline: uint32
}

struct RegistryStorage {
    guardianAddr: address
    oracleAddr: address
    wtonMasterAddr: address
    minClientVersion: uint32
    entryCount: uint32
    versions: map<uint32, Cell<MarketVersionEntry>>
    latest: map<uint16, Cell<LatestMarketEntry>>
    usedPools: map<uint256, uint32>
    processedOps: map<uint64, uint32>
}

fun RegistryStorage.load(): RegistryStorage {
    return RegistryStorage.fromCell(contract.getData());
}

fun RegistryStorage.save(self) {
    contract.setData(self.toCell());
}

@inline
fun versionKey(marketId: uint16, version: uint16): uint32 {
    return (((marketId as uint32) << 16) | (version as uint32));
}

@inline
fun zeroBasechainAddr(): address {
    return address.fromWorkchainAndHash(0, 0);
}

@inline
fun packAddressSlice(a: address): slice {
    return beginCell().storeAddress(a).endCell().beginParse();
}

@inline
fun packAddrNoneSlice(): slice {
    return beginCell().storeUint(0, 2).endCell().beginParse();
}

@inline
fun assertBasechain(a: address) {
    val (wc, h) = parseStdAddress(a);
    assert(wc == 0 && h != 0) throw ERR_INVALID_PARAM;
}

// Preserve all pre-existing TON above MIN_STORAGE_RESERVE; reserve it first so
// mode 128 (carry all balance) returns only the remaining inbound value
// (never sweeps pre-funded balance).
@inline
fun reservePreFundedAndReturnExcess(inValue: coins, sender: address) {
    val origBal = contract.getOriginalBalance() as int;
    val inVal = inValue as int;
    val preBal = origBal > inVal ? (origBal - inVal) : 0;
    val minRes = MIN_STORAGE_RESERVE as int;
    val reserveAmt = preBal > minRes ? preBal : minRes;
    reserveToncoinsOnBalance(reserveAmt as coins, RESERVE_MODE_AT_MOST);
    val excess = createMessage({
        bounce: BounceMode.NoBounce,
        value: 0,
        dest: sender,
    });
    excess.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
}

fun onExternalMessage(inMsg: slice) {
    // Reject ALL external messages unconditionally before acceptExternalMessage()
    throw ERR_EXTERNAL_FORBIDDEN;
}

fun onBouncedMessage(in: InMessageBounced) {
    // No bounceable outbound messages are ever emitted (excess uses NoBounce).
    return;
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

    // R-1: reject unknown opcodes and enforce calibrated ingress floor BEFORE Storage.load().
    if (
        op != OP_REG_REGISTER_MARKET &&
        op != OP_REG_PROPOSE_UPGRADE &&
        op != OP_REG_SET_STATUS &&
        op != OP_REG_SET_CORE_ADDRESSES
    ) {
        throw 0xffff;
    }
    assert(in.valueCoins >= MIN_OP_GAS_REGISTRY) throw ERR_INSUFFICIENT_GAS;
    if (body.remainingBitsCount() < 64) {
        return;
    }
    val opId = body.loadUint(64) as uint64;
    var st = RegistryStorage.load();

    if (op == OP_REG_REGISTER_MARKET) {
        assert(in.senderAddress == st.guardianAddr) throw ERR_UNAUTHORIZED;
        assert(!st.processedOps.exists(opId)) throw ERR_DUPLICATE_OP;
        val marketId = body.loadUint(16) as uint16;
        val version = body.loadUint(16) as uint16;
        val poolAddr = body.loadAddress();
        val codeHash = body.loadUint(256);
        body.assertEnd();

        assertBasechain(poolAddr);
        assert((version as int) > 0) throw ERR_INVALID_PARAM;
        assert(codeHash != 0) throw ERR_INVALID_PARAM;
        val key = versionKey(marketId, version);
        assert(!st.versions.exists(key)) throw ERR_DUPLICATE_OP;
        // Exactly one ACTIVE version per market: registration is initial-only.
        assert(!st.latest.exists(marketId)) throw ERR_DUPLICATE_OP;
        val (_, poolHash) = parseStdAddress(poolAddr);
        assert(!st.usedPools.exists(poolHash)) throw ERR_DUPLICATE_OP;

        val entry = MarketVersionEntry {
            poolAddr,
            status: REG_STATUS_ACTIVE,
            hasSuccessor: false,
            successorAddr: zeroBasechainAddr(),
            codeHash,
            deployedAt: blockchain.now() as uint32,
            migrationDeadline: 0,
        };
        st.versions.set(key, entry.toCell());
        st.usedPools.set(poolHash, key);
        val latest = LatestMarketEntry {
            activeVersion: version,
            sunsetVersion: 0,
            hasSunset: false,
            migrationDeadline: 0,
        };
        st.latest.set(marketId, latest.toCell());
        st.processedOps.set(opId, 1);
        st.entryCount = ((st.entryCount as int) + 1) as uint32;
        st.save();
        reservePreFundedAndReturnExcess(in.valueCoins, in.senderAddress);
        return;
    }

    if (op == OP_REG_PROPOSE_UPGRADE) {
        assert(in.senderAddress == st.guardianAddr) throw ERR_UNAUTHORIZED;
        assert(!st.processedOps.exists(opId)) throw ERR_DUPLICATE_OP;
        val marketId = body.loadUint(16) as uint16;
        val oldVersion = body.loadUint(16) as uint16;
        val newVersion = body.loadUint(16) as uint16;
        val newPoolAddr = body.loadAddress();
        val newCodeHash = body.loadUint(256);
        val migrationDeadline = body.loadUint(32) as uint32;
        body.assertEnd();

        assertBasechain(newPoolAddr);
        assert(newCodeHash != 0) throw ERR_INVALID_PARAM;
        assert((newVersion as int) > (oldVersion as int)) throw ERR_INVALID_PARAM;
        assert((migrationDeadline as int) > blockchain.now()) throw ERR_INVALID_PARAM;

        val oldKey = versionKey(marketId, oldVersion);
        val oldFound = st.versions.get(oldKey);
        assert(oldFound.isFound) throw ERR_INVALID_PARAM;
        var oldEntry = oldFound.loadValue().load();
        assert(oldEntry.status == REG_STATUS_ACTIVE) throw ERR_INVALID_PARAM;
        assert(newPoolAddr != oldEntry.poolAddr) throw ERR_INVALID_PARAM;

        val latestFound = st.latest.get(marketId);
        assert(latestFound.isFound) throw ERR_INVALID_PARAM;
        var latest = latestFound.loadValue().load();
        assert((latest.activeVersion as int) == (oldVersion as int)) throw ERR_INVALID_PARAM;
        // A previous sunset version must be explicitly DEPRECATED before a
        // further upgrade can overwrite the single latest sunset pointer.
        if (latest.hasSunset) {
            val sunsetFound = st.versions.get(versionKey(marketId, latest.sunsetVersion));
            assert(sunsetFound.isFound) throw ERR_INVALID_PARAM;
            assert(sunsetFound.loadValue().load().status == REG_STATUS_DEPRECATED) throw ERR_INVALID_PARAM;
        }

        val newKey = versionKey(marketId, newVersion);
        assert(!st.versions.exists(newKey)) throw ERR_DUPLICATE_OP;
        val (_, newPoolHash) = parseStdAddress(newPoolAddr);
        assert(!st.usedPools.exists(newPoolHash)) throw ERR_DUPLICATE_OP;

        // Immutable V1: keep poolAddr/codeHash/deployedAt untouched; mark SUNSET
        // with successor pointer and migration deadline.
        oldEntry.status = REG_STATUS_SUNSET;
        oldEntry.hasSuccessor = true;
        oldEntry.successorAddr = newPoolAddr;
        oldEntry.migrationDeadline = migrationDeadline;
        st.versions.set(oldKey, oldEntry.toCell());

        val newEntry = MarketVersionEntry {
            poolAddr: newPoolAddr,
            status: REG_STATUS_ACTIVE,
            hasSuccessor: false,
            successorAddr: zeroBasechainAddr(),
            codeHash: newCodeHash,
            deployedAt: blockchain.now() as uint32,
            migrationDeadline,
        };
        st.versions.set(newKey, newEntry.toCell());
        st.usedPools.set(newPoolHash, newKey);

        latest.activeVersion = newVersion;
        latest.sunsetVersion = oldVersion;
        latest.hasSunset = true;
        latest.migrationDeadline = migrationDeadline;
        st.latest.set(marketId, latest.toCell());
        st.processedOps.set(opId, 1);
        st.entryCount = ((st.entryCount as int) + 1) as uint32;
        st.save();
        reservePreFundedAndReturnExcess(in.valueCoins, in.senderAddress);
        return;
    }

    if (op == OP_REG_SET_STATUS) {
        assert(in.senderAddress == st.guardianAddr) throw ERR_UNAUTHORIZED;
        assert(!st.processedOps.exists(opId)) throw ERR_DUPLICATE_OP;
        val marketId = body.loadUint(16) as uint16;
        val version = body.loadUint(16) as uint16;
        val newStatus = body.loadUint(8) as uint8;
        body.assertEnd();

        assert((newStatus as int) <= (REG_STATUS_DEPRECATED as int)) throw ERR_INVALID_PARAM;
        val key = versionKey(marketId, version);
        val found = st.versions.get(key);
        assert(found.isFound) throw ERR_INVALID_PARAM;
        var entry = found.loadValue().load();
        // Strictly monotonic: ACTIVE(0) -> SUNSET(1) -> DEPRECATED(2); never reverts.
        assert((newStatus as int) > (entry.status as int)) throw ERR_INVALID_PARAM;
        // 1:1 with Lean RegistryInvariant.latestActive: the latest active version
        // can only leave ACTIVE via OP_REG_PROPOSE_UPGRADE; never strand latest.activeVersion.
        val latestFound = st.latest.get(marketId);
        assert(
            !latestFound.isFound ||
                (latestFound.loadValue().load().activeVersion as int) != (version as int)
        ) throw ERR_INVALID_PARAM;
        entry.status = newStatus;
        // codeHash (and poolAddr/successor/deployedAt) are never altered here.
        st.versions.set(key, entry.toCell());
        st.processedOps.set(opId, 1);
        st.save();
        reservePreFundedAndReturnExcess(in.valueCoins, in.senderAddress);
        return;
    }

    if (op == OP_REG_SET_CORE_ADDRESSES) {
        assert(in.senderAddress == st.guardianAddr) throw ERR_UNAUTHORIZED;
        assert(!st.processedOps.exists(opId)) throw ERR_DUPLICATE_OP;
        val oracleAddr = body.loadAddress();
        val wtonMasterAddr = body.loadAddress();
        val minClientVersion = body.loadUint(32) as uint32;
        body.assertEnd();

        assertBasechain(oracleAddr);
        assertBasechain(wtonMasterAddr);
        st.oracleAddr = oracleAddr;
        st.wtonMasterAddr = wtonMasterAddr;
        st.minClientVersion = minClientVersion;
        st.processedOps.set(opId, 1);
        st.save();
        reservePreFundedAndReturnExcess(in.valueCoins, in.senderAddress);
        return;
    }

    throw 0xffff;
}

// ============================================================
// Get-Methods (pinned 1:1 with services-rs ton/registry.rs)
// ============================================================

get fun getRegistryInfo(): (int, int, address, address, address, int) {
    val st = RegistryStorage.load();
    return (
        PROTOCOL_VERSION as int,
        st.minClientVersion as int,
        st.guardianAddr,
        st.oracleAddr,
        st.wtonMasterAddr,
        st.entryCount as int
    );
}

get fun getMarketVersion(marketId: int, version: int): (int, slice, int, slice, int, int, int) {
    val st = RegistryStorage.load();
    val mid = (marketId & 0xffff) as uint16;
    val ver = (version & 0xffff) as uint16;
    val found = st.versions.get(versionKey(mid, ver));
    if (!found.isFound) {
        return (
            0,
            packAddressSlice(zeroBasechainAddr()),
            0,
            packAddrNoneSlice(),
            0,
            0,
            0
        );
    }
    val entry = found.loadValue().load();
    var successor: slice = packAddrNoneSlice();
    if (entry.hasSuccessor) {
        successor = packAddressSlice(entry.successorAddr);
    }
    return (
        -1,
        packAddressSlice(entry.poolAddr),
        entry.status as int,
        successor,
        entry.codeHash as int,
        entry.deployedAt as int,
        entry.migrationDeadline as int
    );
}

get fun getLatestMarketVersion(marketId: int): (int, int, slice, int, slice, int) {
    val st = RegistryStorage.load();
    val mid = (marketId & 0xffff) as uint16;
    val found = st.latest.get(mid);
    if (!found.isFound) {
        return (
            0,
            0,
            packAddressSlice(zeroBasechainAddr()),
            0,
            packAddrNoneSlice(),
            0
        );
    }
    val latest = found.loadValue().load();
    var activePool = zeroBasechainAddr();
    val activeLookup = st.versions.get(versionKey(mid, latest.activeVersion));
    if (activeLookup.isFound) {
        activePool = activeLookup.loadValue().load().poolAddr;
    }
    var sunsetPool: slice = packAddrNoneSlice();
    if (latest.hasSunset) {
        val sunsetLookup = st.versions.get(versionKey(mid, latest.sunsetVersion));
        if (sunsetLookup.isFound) {
            sunsetPool = packAddressSlice(sunsetLookup.loadValue().load().poolAddr);
        }
    }
    return (
        -1,
        latest.activeVersion as int,
        packAddressSlice(activePool),
        latest.sunsetVersion as int,
        sunsetPool,
        latest.migrationDeadline as int
    );
}
