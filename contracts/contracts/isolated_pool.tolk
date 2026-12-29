tolk 1.5

import "common/opcodes"
import "common/math"
import "common/wotsc256"

// ============================================================
// Aegis TON-PQ: IsolatedPool Actor (1:1 Collateral / Loan)
//   - Uniform TEP-74 Jetton Wallets (one-time locked init)
//   - Virtual Shares (10^6, 1) + directed rounding
//   - Direct compounding via Bounded C^1 Adaptive IRM + Pade33_m6
//   - 96-bit (op, op_id) header + TVM v12 BounceMode.RichBounce
//   - Escrow maps: escrowIn, escrowOut, escrowLiq, quarantine,
//     pull-claimable refundL/refundC, processedOps, cached
//     accountedLExtra / accountedCExtra
//   - Lock-independent Repay & Liquidate (even when paused or CB-tripped)
//   - 2-Tier Bad Debt Shield (R_reserve -> isolated S_total)
//   - EWMA Outflow Circuit Breaker + rawReserve(MIN_STORAGE_RESERVE)
// ============================================================

const ESCROW_KIND_REFUND: uint8    = 5;
const ESCROW_KIND_LIQ_SEIZE: uint8 = 6;
const ESCROW_KIND_SUPPLY_BOUNCE: uint8 = 7;

const RECENT_SETTLED_TTL_SEC: uint32 = 120; // unsettled-bounce grace window for OP_JETTON_EXCESSES recovery
const SETTLED_ARCHIVE_TTL_SEC: uint32 = 86400; // 24h hard TTL bound for settledArchive entries
const MAX_LEGACY_BOUNCE_SCAN: int = 16; // strict iteration cap for legacy short-body bounce scans

// Realistic settle-time gas floor for direct seized-collateral delivery:
// after transfer_notification -> OP_LIQ_EXEC -> OP_LIQ_SETTLE, standard
// 0.15 TON forward gas leaves ~0.09-0.12 TON; MIN_OP_GAS_LIQ remains the
// entry/wrapper floor (0.15 TON), while settle requires 0.08 TON to cover
// JETTON_TRANSFER_GAS (0.08 TON) and keep the clean refundC fallback below it.
const LIQ_SETTLE_DIRECT_GAS: coins = 80000000;

const JW_STATE_PRE_JW: uint8  = 0;
const JW_STATE_SENT: uint8    = 1;
const JW_STATE_BOUNCED: uint8 = 2;

struct PoolAddresses {
    guardianAddr: address
    oracleAddr: address
    deployerAddr: address
    userPosCode: cell
    userPosEmptyBal: cell
    userPosEmptyAct: cell
    userPosEmptyPq: cell
}

struct JettonDerivation {
    loanJettonMaster: address
    colJettonMaster: address
    hasSilentBounceFlag: bool
    loanLayout: uint8
    colLayout: uint8
    loanWalletCode: cell
    colWalletCode: cell
}

@inline
fun derivLayout(raw: uint8): uint8 {
    return (((raw as int) & 0x3f) as uint8);
}

@inline
fun derivSilent(raw: uint8, fallback: bool): bool {
    if (((raw as int) & 0x40) != 0) {
        return (((raw as int) & 0x80) != 0);
    }
    return fallback;
}

@inline
fun parseJettonDerivation(derivCell: cell): JettonDerivation {
    var s = derivCell.beginParse();
    val loanMaster = s.loadAddress();
    val colMaster = s.loadAddress();
    val silentFlag = s.loadBool();
    var loanLayout: uint8 = 0;
    var colLayout: uint8 = 0;
    val extBits = s.remainingBitsCount();
    if (extBits == 8) {
        // Newer single-layout explicit encoding: layout applies to both sides
        val l = s.loadUint(8) as uint8;
        loanLayout = l;
        colLayout = l;
    } else if (extBits == 16) {
        // Canonical per-side layout encoding (loanLayout, colLayout)
        loanLayout = s.loadUint(8) as uint8;
        colLayout = s.loadUint(8) as uint8;
    } else {
        // Legacy cell without layout byte(s): defaults to standard TEP-74 layout 0
        assert(extBits == 0) throw ERR_INVALID_PARAM;
    }
    assert(s.remainingBitsCount() == 0) throw ERR_INVALID_PARAM;
    val loanCode = s.loadRef();
    val colCode = s.loadRef();
    assert(s.remainingRefsCount() == 0) throw ERR_INVALID_PARAM;
    return JettonDerivation {
        loanJettonMaster: loanMaster,
        colJettonMaster: colMaster,
        hasSilentBounceFlag: silentFlag,
        loanLayout,
        colLayout,
        loanWalletCode: loanCode,
        colWalletCode: colCode,
    };
}

struct PoolJettons {
    loanJettonWallet: address
    colJettonWallet: address
    walletsLocked: bool
    derivation: Cell<JettonDerivation>
}

struct PoolLedgers {
    sTotal: uint128
    sShares: uint128
    bTotal: uint128
    bShares: uint128
    rReserve: uint128
    badDebtSocialized: uint128
    cTotal: uint128
}

struct PoolExtraLedgers {
    cShares: uint128
    accountedLExtra: uint128
    accountedCExtra: uint128
    skimSeq: uint32
    badDebtPauseBaseline: uint128
    reserveWithdrawnCumulative: uint128
    recentSettled: map<uint64, RecentSettledEntry>
    settledArchive: map<uint64, RecentSettledEntry>
}

struct RiskParams {
    colDecimals: uint8
    loanDecimals: uint8
    colFeedId: uint16
    loanFeedId: uint16
    lltvWad: uint128
    hfTargetWad: uint128
    hfCritWad: uint128
    lifMinWad: uint128
    lifMaxWad: uint128
    epsilonWad: uint128
    phiLiqWad: uint128
}

struct IrmParams {
    reserveFactorWad: uint128
    uStarWad: uint128
    kDWad: uint128
    kUWad: uint128
    kPWad: uint128
    dzMaxWad: uint128
    rStarMinWad: uint128
}

struct IrmParams2 {
    rStarMaxWad: uint128
    rMinWad: uint128
    rMaxWad: uint128
    alphaBwWad: uint128
    alphaLiqWad: uint128
    gammaOracleWad: uint128
    tMaxBw: uint32
    tMaxLiq: uint32
}

struct CbAndOracleParams {
    deltaMaxLiqWad: uint128
    cbGammaWad: uint128
    cbWindowSec: uint32
    cbBetaInWad: uint128
    tLockSec: uint32
    dustLoanUnits: uint128
}

struct PoolCollateralDynamic {
    outflowEwmaCol: uint128
    tvlRefEmaCol: uint128
    lastCbTsCol: uint32
}

struct PoolDynamic {
    lastAccrualTs: uint32
    rStarWad: uint128
    outflowEwma: uint128
    tvlRefEma: uint128
    lastCbTs: uint32
    epochId: uint64
    epochTs: uint32
    epochPriceRoot: uint256
    colCb: Cell<PoolCollateralDynamic>
}

struct PoolStateGroup {
    ledgers: Cell<PoolLedgers>
    extraLedgers: Cell<PoolExtraLedgers>
    dynamic: Cell<PoolDynamic>
}

struct PoolAllParams {
    risk: Cell<RiskParams>
    irm1: Cell<IrmParams>
    irm2: Cell<IrmParams2>
    cb: Cell<CbAndOracleParams>
}

struct SecurityGuards {
    maxPriceJumpBps: uint16
    anchorColPriceWad: uint128
    anchorLoanPriceWad: uint128
    maxSingleBorrow: coins
    maxSingleWithdraw: coins
    badDebtAutoPauseBps: uint16
}

struct PoolConfigGroup {
    addresses: Cell<PoolAddresses>
    jettons: Cell<PoolJettons>
    params: Cell<PoolAllParams>
    guards: Cell<SecurityGuards>?
}

// Backward-compatible lazy loader: legacy config cells without the trailing
// optional guards ref decode as guards = null.
@inline
fun loadPoolConfig(cfgCell: cell): PoolConfigGroup {
    var s = cfgCell.beginParse();
    val addresses = s.loadRef() as Cell<PoolAddresses>;
    val jettons = s.loadRef() as Cell<PoolJettons>;
    val params = s.loadRef() as Cell<PoolAllParams>;
    var guards: Cell<SecurityGuards>? = null;
    if (!s.isEndOfBits() && s.loadBool()) {
        guards = s.loadRef() as Cell<SecurityGuards>;
    }
    return PoolConfigGroup {
        addresses,
        jettons,
        params,
        guards,
    };
}

// Sentinel map keys inside aux.refundL for on-chain guarded TVL caps.
// Real address hashes cannot collide with these; refund operations are keyed by sender address hash.
const CAP_SUPPLY_KEY: uint256 = 0xc0de000000000000000000000000000000000000000000000000000000000001;
const CAP_COL_KEY: uint256    = 0xc0de000000000000000000000000000000000000000000000000000000000002;

@inline
fun hasSunsetMode(st: PoolStorage): bool {
    return (((st.marketId as int) & 0x8000) != 0);
}

@inline
fun readCap(aux: PoolAuxiliary, key: uint256): int {
    val entry = aux.refundL.get(key);
    return entry.isFound ? (entry.loadValue() as int) : 0;
}

@inline
fun writeCap(mutate aux: PoolAuxiliary, key: uint256, amount: int) {
    if (amount > 0) {
        aux.refundL.set(key, amount as uint128);
    } else {
        if (aux.refundL.exists(key)) {
            aux.refundL.delete(key);
        }
    }
}

struct EscrowInEntry {
    isCol: bool
    ownerHash: uint256
    fromHash: uint256
    amount: uint128
    shares: uint128
    opId: uint64
}

struct EscrowOutEntry {
    isCol: bool
    recipientHash: uint256
    amount: uint128
    shares: uint128 // withdraw/exit/refund/seize shares, or debt shares for OP_KIND_BRW
    kind: uint8
    posCommitted: bool
    jwState: uint8
    createdAt: uint32
    createdSkimSeq: uint32
    opId: uint64
}

struct EscrowLiqEntry {
    payerHash: uint256
    targetOwnerHash: uint256
    amount: uint128
    opId: uint64
    createdAt: uint32
}

struct QuarantineEntry {
    isCol: bool
    ownerHash: uint256
    recipientHash: uint256
    amount: uint128
    shares: uint128
    debtShares: uint128
    kind: uint8
    posCommitted: bool
    jwState: uint8
    createdAt: uint32
    opId: uint64
}

struct RecentSettledEntry {
    tag: uint64
    isCol: bool
    ownerHash: uint256 // refund target hash (escrow recipientHash)
    amount: uint128
    settledAt: uint32
    escrowKey: uint256 // actor-scoped escrow key for timeout recovery after prune
    createdSkimSeq: uint32 // extra.skimSeq at escrow creation for SKIM backing check
}

// Actor-scoped uint256 keys (SHA256(ownerHash || opId)); values are stored as Cell to keep
// hashmap leaf cells under the 1023-bit limit for arbitrary 256-bit key labels.
struct PoolEscrows {
    escrowIn: map<uint256, Cell<EscrowInEntry>>
    escrowOut: map<uint256, EscrowOutEntry>
    escrowLiq: map<uint256, EscrowLiqEntry>
    quarantine: map<uint256, Cell<QuarantineEntry>>
}

struct PoolAuxiliary {
    refundL: map<uint256, uint128>
    refundC: map<uint256, uint128>
    processedOps: map<uint256, uint32>
    processedCount: uint32
    nextTransferTag: uint64
    transferTags: map<uint64, uint256>
}

struct PoolStorage {
    marketId: uint16
    paused: bool
    haltedInsolvent: bool
    state: Cell<PoolStateGroup>
    config: Cell<PoolConfigGroup>
    escrows: Cell<PoolEscrows>
    aux: Cell<PoolAuxiliary>
}

fun PoolStorage.load(): PoolStorage {
    return PoolStorage.fromCell(contract.getData());
}

fun PoolStorage.save(self) {
    contract.setData(self.toCell());
}

// ============================================================
// Deterministic StateInit Helpers
// ============================================================

@inline
fun userPosAutoDeploy(
    userPosCode: cell,
    emptyBal: cell,
    emptyAct: cell,
    emptyPq: cell,
    ownerHash: uint256
): AutoDeployAddress {
    val myAddr = contract.getAddress();
    val (myWc, _) = parseStdAddress(myAddr);
    val data = beginCell()
        .storeBool(false)
        .storeAddress(myAddr)
        .storeUint(ownerHash, 256)
        .storeRef(emptyBal)
        .storeRef(emptyAct)
        .storeRef(emptyPq)
        .storeBool(false)
        .endCell();
    return AutoDeployAddress {
        workchain: myWc,
        stateInit: ContractState {
            code: userPosCode,
            data,
        },
    };
}

@inline
fun calcUserPosAddress(
    userPosCode: cell,
    emptyBal: cell,
    emptyAct: cell,
    emptyPq: cell,
    ownerHash: uint256
): address {
    return userPosAutoDeploy(userPosCode, emptyBal, emptyAct, emptyPq, ownerHash).calculateAddress();
}

@inline
fun calcExpectedJettonWallet(
    ownerAddr: address,
    masterAddr: address,
    walletCode: cell,
    hasSilentBounceFlag: bool,
    layout: uint8
): address {
    val (myWc, _) = parseStdAddress(contract.getAddress());
    var b = beginCell();
    if (layout == 1) {
        // Jetton v2 / TON USDT: status: uint4 = 0, balance: coins = 0, owner, master;
        // NO walletCode ref embedded in StateInit.data.
        b = b.storeUint(0, 4)
             .storeCoins(0)
             .storeAddress(ownerAddr)
             .storeAddress(masterAddr);
    } else {
        // Standard TEP-74 (layout 0): balance: coins = 0, owner, master,
        // [optional bool silentBounce], ref walletCode.
        b = b.storeCoins(0)
             .storeAddress(ownerAddr)
             .storeAddress(masterAddr);
        if (hasSilentBounceFlag) {
            b = b.storeBool(false);
        }
        b = b.storeRef(walletCode);
    }
    return AutoDeployAddress {
        workchain: myWc,
        stateInit: ContractState {
            code: walletCode,
            data: b.endCell(),
        },
    }.calculateAddress();
}

// ============================================================
// Atomic Escrow / Refund / Accounting Helpers
// ============================================================

@inline
fun addRefund(mutate aux: PoolAuxiliary, mutate extra: PoolExtraLedgers, isCol: bool, ownerHash: uint256, amount: int) {
    if (amount <= 0) { return; }
    if (isCol) {
        val prev = aux.refundC.get(ownerHash);
        val cur = prev.isFound ? (prev.loadValue() as int) : 0;
        aux.refundC.set(ownerHash, (cur + amount) as uint128);
        extra.accountedCExtra = ((extra.accountedCExtra as int) + amount) as uint128;
    } else {
        val prev = aux.refundL.get(ownerHash);
        val cur = prev.isFound ? (prev.loadValue() as int) : 0;
        aux.refundL.set(ownerHash, (cur + amount) as uint128);
        extra.accountedLExtra = ((extra.accountedLExtra as int) + amount) as uint128;
    }
}

// Safe payload readers used after Jettons have already been received:
// malformed/truncated data returns ok=false instead of throwing (NoBounce trap).
@inline
fun tryLoadCoinsSafe(mutate s: slice): (bool, int) {
    if (s.remainingBitsCount() < 4) {
        return (false, 0);
    }
    val n = s.preloadUint(4) as int;
    if (s.remainingBitsCount() < 4 + n * 8) {
        return (false, 0);
    }
    s.skipBits(4);
    if (n == 0) {
        return (true, 0);
    }
    return (true, s.loadUint(n * 8) as int);
}

@inline
fun tryLoadStdAddressSafe(mutate s: slice): (bool, address) {
    if (s.remainingBitsCount() < 267 || s.preloadUint(3) != 4) {
        return (false, address.fromWorkchainAndHash(0, 0));
    }
    return (true, s.loadAddress());
}

@inline
fun packJettonTransfer(opId: uint64, amount: int, dest: address, responseDest: address): cell {
    return beginCell()
        .storeUint(OP_JETTON_TRANSFER, 32)
        .storeUint(opId, 64)
        .storeCoins(amount)
        .storeAddress(dest)
        .storeAddress(responseDest)
        .storeBool(false) // custom_payload = null
        .storeCoins(0)    // forward_ton_amount = 0 (always!)
        .storeBool(false) // forward_payload = empty inline
        .endCell();
}

@inline
fun sendJettonTransfer(
    poolJettonWallet: address,
    opId: uint64,
    amount: int,
    dest: address,
    attachValue: coins,
    sendMode: int
) {
    val body = packJettonTransfer(opId, amount, dest, contract.getAddress());
    val msg = createMessage({
        bounce: BounceMode.RichBounce,
        value: attachValue,
        dest: poolJettonWallet,
        body: body,
    });
    msg.send(sendMode);
}

@inline
fun processedOpKey(ownerHash: uint256, opId: uint64): uint256 {
    return sha256_1b_u(beginCell().storeUint(ownerHash, 256).storeUint(opId, 64));
}

@inline
fun calcReserveCushion(rReserve: int, bTotal: int, withdrawnCum: int): (int, int) {
    // Ceiling 20% of cumulative reserve ever accumulated (rReserve + withdrawnCum) and
    // ceiling 0.50% of bTotal; larger cushion always remains. Anchoring the 20% floor to
    // cumulative reserve prevents repeated withdrawals from ratcheting the cushion down.
    val totalReserveBase = rReserve + withdrawnCum;
    val pctReserve = (totalReserveBase * 2000 + 9999) / 10000;
    val pctBorrow = (bTotal * 50 + 9999) / 10000;
    val minCushion = pctReserve >= pctBorrow ? pctReserve : pctBorrow;
    val withdrawable = rReserve > minCushion ? (rReserve - minCushion) : 0;
    return (withdrawable, minCushion);
}

// Hash-derived, non-sequential transfer tag bound to (counter, actor-scoped key, amount, lt).
// Skips 0 and any tag already live in transferTags or awaiting bounce recovery in recentSettled.
@inline
fun allocateTransferTag(
    mutate aux: PoolAuxiliary,
    extra: PoolExtraLedgers,
    escrowKey: uint256,
    amount: int,
    createdLt: uint64
): uint64 {
    val counter = aux.nextTransferTag;
    val h = sha256_1b_u(
        beginCell()
            .storeUint(counter, 64)
            .storeUint(escrowKey, 256)
            .storeUint(amount as uint128, 128)
            .storeUint(createdLt, 64)
    );
    // Embed low 32 bits of the monotonic counter as a nonce: tags allocated within
    // any 2^32 consecutive allocations are guaranteed distinct (hash-derived high 32 bits).
    val low = (counter as int) & 0xffffffff;
    var tag = (((h as int) & 0xffffffff00000000) | low) as uint64;
    aux.nextTransferTag = ((counter as int) + 1) as uint64;
    if (low == 0) {
        // Wrap boundary / zero guard: probe live registries for collision-free nonzero tag
        var c = counter;
        var ok = false;
        while (!ok) {
            val h2 = sha256_1b_u(
                beginCell()
                    .storeUint(c, 64)
                    .storeUint(escrowKey, 256)
                    .storeUint(amount as uint128, 128)
                    .storeUint(createdLt, 64)
            );
            val low2 = (c as int) & 0xffffffff;
            val cand = (((h2 as int) & 0xffffffff00000000) | low2) as uint64;
            c = ((c as int) + 1) as uint64;
            if (
                cand != 0 &&
                (aux.transferTags.isEmpty() || !aux.transferTags.exists(cand)) &&
                (extra.recentSettled.isEmpty() || !extra.recentSettled.exists(cand)) &&
                (extra.settledArchive.isEmpty() || !extra.settledArchive.exists(cand))
            ) {
                tag = cand;
                ok = true;
            }
        }
        aux.nextTransferTag = c;
    }
    aux.transferTags.set(tag, escrowKey);
    return tag;
}

// Preserve all pre-existing contract TON above MIN_STORAGE_RESERVE so SEND_MODE_CARRY_ALL_BALANCE
// can only forward value originating from the current inbound message.
@inline
fun reservePreFunded(inValue: coins) {
    val preBal = (contract.getOriginalBalance() as int) - (inValue as int);
    val minRes = MIN_STORAGE_RESERVE as int;
    val reserveAmt = preBal > minRes ? preBal : minRes;
    reserveGramsOnBalance(maxInt(reserveAmt, 0) as coins, RESERVE_MODE_AT_MOST);
}

// Bounded pruning of stale recentSettled entries (at most 16 examined per call).
@inline
fun pruneRecentSettled(mutate extra: PoolExtraLedgers, nowTs: int): int {
    var examined = 0;
    var pruned = 0;
    var cur = extra.recentSettled.findFirst();
    while (cur.isFound && examined < 16) {
        val rs = cur.loadValue();
        val next = extra.recentSettled.iterateNext(cur);
        if (nowTs > (rs.settledAt as int) + (RECENT_SETTLED_TTL_SEC as int)) {
            // M-4: move stale entries to a persistent archive instead of destroying
            // bounce/timeout recovery data after the 120s TTL.
            extra.recentSettled.delete(rs.tag);
            extra.settledArchive.set(rs.tag, rs);
            pruned += 1;
        }
        cur = next;
        examined += 1;
    }
    return pruned;
}

// Bounded incremental pruning of expired settledArchive entries (hard 24h TTL).
@inline
fun pruneSettledArchive(mutate extra: PoolExtraLedgers, nowTs: int, maxEntries: int): int {
    var examined = 0;
    var pruned = 0;
    var cur = extra.settledArchive.findFirst();
    while (cur.isFound && examined < maxEntries) {
        val ae = cur.loadValue();
        val next = extra.settledArchive.iterateNext(cur);
        if (nowTs > (ae.settledAt as int) + (SETTLED_ARCHIVE_TTL_SEC as int)) {
            extra.settledArchive.delete(ae.tag);
            pruned += 1;
        }
        cur = next;
        examined += 1;
    }
    return pruned;
}

@inline
fun rollbackCbOutflow(mutate dyn: PoolDynamic, amount: int) {
    if (amount > 0) {
        val cur = dyn.outflowEwma as int;
        dyn.outflowEwma = (cur >= amount ? (cur - amount) : 0) as uint128;
    }
}

@inline
fun countMapEntries<K, V>(m: map<K, V>): int {
    var count = 0;
    var cur = m.findFirst();
    while (cur.isFound) {
        count += 1;
        cur = m.iterateNext(cur);
    }
    return count;
}

// ============================================================
// IRM Accrual, Oracle Dual-Proof Check & EWMA Circuit Breaker
// ============================================================

@inline
fun validateIrmConfig(paramsCell: Cell<PoolAllParams>) {
    val vParams = paramsCell.load();
    val vIrm1 = vParams.irm1.load();
    validateIrmParams(vIrm1.uStarWad as int, vIrm1.kDWad as int, vIrm1.kUWad as int);
}

@inline
fun validateIrmConfigLoaded(params: PoolAllParams) {
    var s = params.irm1.beginParse();
    s.skipBits(128); // reserveFactorWad
    val uStarWad = s.loadUint(128) as int;
    val kDWad = s.loadUint(128) as int;
    val kUWad = s.loadUint(128) as int;
    validateIrmParams(uStarWad, kDWad, kUWad);
}

@inline
fun loadRiskCore(params: PoolAllParams): (int, int, int) {
    var s = params.risk.beginParse();
    val colDecimals = s.loadUint(8) as int;
    val loanDecimals = s.loadUint(8) as int;
    s.skipBits(32); // colFeedId + loanFeedId
    val lltvWad = s.loadUint(128) as int;
    return (colDecimals, loanDecimals, lltvWad);
}

@inline
fun clearGhostBorrowDebt(mutate st: PoolStorage, mutate ledgers: PoolLedgers) {
    val d = ledgers.bTotal as int;
    if (d <= 0) { return; }
    ledgers.bTotal = 0;
    val dR = minInt(d, ledgers.rReserve as int);
    ledgers.rReserve = ((ledgers.rReserve as int) - dR) as uint128;
    val dS = d - dR;
    if (dS > 0) {
        val dSActual = minInt(dS, ledgers.sTotal as int);
        ledgers.sTotal = ((ledgers.sTotal as int) - dSActual) as uint128;
        ledgers.badDebtSocialized = ((ledgers.badDebtSocialized as int) + dSActual) as uint128;
        if (ledgers.sTotal == 0) {
            st.haltedInsolvent = true;
        }
    }
}

@inline
fun accrueIrm(
    mutate ledgers: PoolLedgers,
    mutate dyn: PoolDynamic,
    paramsCell: Cell<PoolAllParams>
) {
    val nowTs = blockchain.now();
    val dt = nowTs - (dyn.lastAccrualTs as int);
    if (dt <= 0) {
        return;
    }
    val params = paramsCell.load();
    val irm1 = params.irm1.load();
    validateIrmParams(irm1.uStarWad as int, irm1.kDWad as int, irm1.kUWad as int);
    val irm2 = params.irm2.load();
    val (newRStar, _, _, deltaBorrow, deltaReserve) = computeIrmAccrual(
        ledgers.sTotal as int,
        ledgers.bTotal as int,
        dyn.rStarWad as int,
        dt,
        irm1.uStarWad as int,
        irm1.kDWad as int,
        irm1.kUWad as int,
        irm1.kPWad as int,
        irm1.dzMaxWad as int,
        irm1.rStarMinWad as int,
        irm2.rStarMaxWad as int,
        irm2.rMinWad as int,
        irm2.rMaxWad as int,
        irm1.reserveFactorWad as int
    );
    dyn.rStarWad = clampUint128(newRStar);
    dyn.lastAccrualTs = nowTs as uint32;
    if (deltaBorrow > 0) {
        // Graceful uint128 clamping: never wrap/truncate on overflow
        val dBorrow = minInt(deltaBorrow, MAX_UINT128);
        val dReserve = minInt(maxInt(deltaReserve, 0), dBorrow);
        ledgers.bTotal = clampUint128((ledgers.bTotal as int) + dBorrow);
        ledgers.sTotal = clampUint128((ledgers.sTotal as int) + dBorrow - dReserve);
        ledgers.rReserve = clampUint128((ledgers.rReserve as int) + dReserve);
    }
}

// Non-throwing Oracle Merkle proof verifier (keeps TEP-74 notifications refund-safe)
fun tryVerifyOracleProof(proofCell: cell, expectedRoot: uint256): (bool, VerifiedOraclePrice) {
    var s = proofCell.beginParse();
    if (s.remainingBitsCount() < 16 + 128 + 128 + 32 + 8) {
        return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
    }
    val feedId = s.loadUint(16);
    val priceWad = s.loadUint(128);
    val sigmaWad = s.loadUint(128);
    val sampleTs = s.loadUint(32);
    val totalSteps = s.loadUint(8);
    if (totalSteps > 16) {
        return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
    }
    if (s.remainingBitsCount() != 0) {
        return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
    }
    if (priceWad == 0) {
        return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
    }

    var cur = sha256_1b_u(
        beginCell()
            .storeUint(DOM_ORACLE, 64)
            .storeUint(1, 8)
            .storeUint(feedId, 16)
            .storeUint(priceWad, 128)
            .storeUint(sigmaWad, 128)
            .storeUint(sampleTs, 32)
    );

    if (totalSteps > 0) {
        if (s.remainingRefsCount() < 1) {
            return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
        }
        val nodeHdr = beginCell().storeUint(DOM_ORACLE, 64).storeUint(2, 8);
        var pathSlice = s.loadRef().beginParse();
        if (pathSlice.remainingBitsCount() < 8) {
            return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
        }
        var countInCell = pathSlice.loadUint(8);
        var done = 0;
        while (done < totalSteps) {
            if (countInCell == 0) {
                if (pathSlice.remainingRefsCount() < 1) {
                    return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
                }
                pathSlice = pathSlice.loadRef().beginParse();
                if (pathSlice.remainingBitsCount() < 8) {
                    return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
                }
                countInCell = pathSlice.loadUint(8);
            }
            if (pathSlice.remainingBitsCount() < 257) {
                return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
            }
            val isRight = pathSlice.loadBool();
            val sib = pathSlice.loadUint(256);
            countInCell -= 1;
            if (isRight) {
                cur = hashOracleNodeB(nodeHdr, cur, sib);
            } else {
                cur = hashOracleNodeB(nodeHdr, sib, cur);
            }
            done += 1;
        }
        if (pathSlice.remainingBitsCount() != 0 || pathSlice.remainingRefsCount() != 0) {
            return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
        }
    }
    if (s.remainingRefsCount() != 0) {
        return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
    }

    if (cur != expectedRoot) {
        return (false, VerifiedOraclePrice { feedId: 0, priceWad: 0, sigmaWad: 0, sampleTs: 0 });
    }
    return (true, VerifiedOraclePrice {
        feedId: feedId as uint16,
        priceWad: priceWad as uint128,
        sigmaWad: sigmaWad as uint128,
        sampleTs: sampleTs as uint32,
    });
}

// Conservative price-jump guard:
// - `enforceJump == true`: risk-increasing ops (borrow / normal collateral withdraw with debt)
//   reject moves outside maxPriceJumpBps WITHOUT mutating stored anchors.
// - `enforceJump == false`: risk-reducing/exit ops (liquidate, emergency exit, 0-debt withdraw)
//   always pass, but ONLY advance anchors when the verified prices remain within
//   maxPriceJumpBps of the stored anchors. Out-of-band risk-reducing prices keep prior
//   anchors unchanged so liquidations/emergency exits cannot poison later borrows.
fun applyPriceJumpGuards(
    mutate cfg: PoolConfigGroup,
    colPrice: int,
    loanPrice: int,
    enforceJump: bool
): bool {
    var g = cfg.guards!.load();
    val jumpBps = g.maxPriceJumpBps as int;
    var withinBand = true;
    if (jumpBps > 0) {
        val colAnchor = g.anchorColPriceWad as int;
        if (colAnchor > 0) {
            val colDiff = colPrice >= colAnchor ? (colPrice - colAnchor) : (colAnchor - colPrice);
            if (colDiff * 10000 > colAnchor * jumpBps) {
                withinBand = false;
            }
        }
        val loanAnchor = g.anchorLoanPriceWad as int;
        if (loanAnchor > 0) {
            val loanDiff = loanPrice >= loanAnchor ? (loanPrice - loanAnchor) : (loanAnchor - loanPrice);
            if (loanDiff * 10000 > loanAnchor * jumpBps) {
                withinBand = false;
            }
        }
    }
    if (enforceJump && !withinBand) {
        return false;
    }
    if (withinBand) {
        g.anchorColPriceWad = colPrice as uint128;
        g.anchorLoanPriceWad = loanPrice as uint128;
        cfg.guards = g.toCell();
    }
    return true;
}

// Returns (ok, reasonCode, colPriceLowWad, loanPriceHighWad)
fun tryVerifyDualOracle(
    dualProofCell: cell,
    dyn: PoolDynamic,
    params: PoolAllParams,
    isLiq: bool
): (bool, int, int, int, int, int) {
    if (dyn.epochPriceRoot == 0) {
        return (false, ERR_ORACLE_STALE, 0, 0, 0, 0);
    }
    var riskSlice = params.risk.beginParse();
    riskSlice.skipBits(16); // colDecimals + loanDecimals
    val colFeedId = riskSlice.loadUint(16) as int;
    val loanFeedId = riskSlice.loadUint(16) as int;
    var irm2Slice = params.irm2.beginParse();
    irm2Slice.skipBits(384); // rStarMaxWad + rMinWad + rMaxWad
    val alphaBwWad = irm2Slice.loadUint(128) as int;
    val alphaLiqWad = irm2Slice.loadUint(128) as int;
    val gammaOracleWad = irm2Slice.loadUint(128) as int;
    val tMaxBw = irm2Slice.loadUint(32) as int;
    val tMaxLiq = irm2Slice.loadUint(32) as int;
    val nowTs = blockchain.now();
    val epochAge = nowTs > (dyn.epochTs as int) ? (nowTs - (dyn.epochTs as int)) : 0;
    val maxAge = isLiq ? tMaxLiq : tMaxBw;
    if (epochAge > maxAge) {
        return (false, ERR_ORACLE_STALE, 0, 0, 0, 0);
    }

    var ds = dualProofCell.beginParse();
    if (ds.remainingRefsCount() < 2) {
        return (false, ERR_ORACLE_PROOF_INVALID, 0, 0, 0, 0);
    }
    val colProofCell = ds.loadRef();
    val loanProofCell = ds.loadRef();
    val (colOk, colVerified) = tryVerifyOracleProof(colProofCell, dyn.epochPriceRoot);
    if (!colOk) {
        return (false, ERR_ORACLE_PROOF_INVALID, 0, 0, 0, 0);
    }
    val (loanOk, loanVerified) = tryVerifyOracleProof(loanProofCell, dyn.epochPriceRoot);
    if (!loanOk) {
        return (false, ERR_ORACLE_PROOF_INVALID, 0, 0, 0, 0);
    }

    if ((colVerified.feedId as int) != colFeedId || (loanVerified.feedId as int) != loanFeedId) {
        return (false, ERR_ORACLE_PROOF_INVALID, 0, 0, 0, 0);
    }
    if (
        (colVerified.sampleTs as int) > nowTs + 30 ||
        (colVerified.sampleTs as int) > (dyn.epochTs as int) + 5 ||
        (loanVerified.sampleTs as int) > nowTs + 30 ||
        (loanVerified.sampleTs as int) > (dyn.epochTs as int) + 5
    ) {
        return (false, ERR_ORACLE_PROOF_INVALID, 0, 0, 0, 0);
    }
    val colSampleAge = nowTs > (colVerified.sampleTs as int) ? (nowTs - (colVerified.sampleTs as int)) : 0;
    val loanSampleAge = nowTs > (loanVerified.sampleTs as int) ? (nowTs - (loanVerified.sampleTs as int)) : 0;
    val colAge = maxInt(epochAge, colSampleAge);
    val loanAge = maxInt(epochAge, loanSampleAge);
    if (colAge > maxAge || loanAge > maxAge) {
        return (false, ERR_ORACLE_STALE, 0, 0, 0, 0);
    }

    val alphaWad = isLiq ? alphaLiqWad : alphaBwWad;
    val (colLow, _, colRelSigma) = computeConservativeOracleBand(
        colVerified.priceWad as int,
        colVerified.sigmaWad as int,
        colAge,
        gammaOracleWad,
        alphaWad
    );
    val (_, loanHigh, loanRelSigma) = computeConservativeOracleBand(
        loanVerified.priceWad as int,
        loanVerified.sigmaWad as int,
        loanAge,
        gammaOracleWad,
        alphaWad
    );

    if (isLiq) {
        var cbSlice = params.cb.beginParse();
        val deltaMax = cbSlice.loadUint(128) as int;
        if (colRelSigma > deltaMax || loanRelSigma > deltaMax) {
            return (false, ERR_ORACLE_SPREAD_HIGH, 0, 0, 0, 0);
        }
    }

    return (true, 0, colLow, loanHigh, colVerified.priceWad as int, loanVerified.priceWad as int);
}

// Updates EWMA outflow and slow TVL EMA; returns false if tripped (without mutating outflowEwma)
fun checkAndUpdateCb(
    mutate dyn: PoolDynamic,
    ledgers: PoolLedgers,
    cb: CbAndOracleParams,
    outAmtLoan: int,
    inAmtLoan: int,
    checkTrip: bool
): bool {
    val nowTs = blockchain.now();
    val dt = dyn.lastCbTs == 0 ? 0 : maxInt(0, nowTs - (dyn.lastCbTs as int));
    val newOut = computeEwmaOutflow(
        dyn.outflowEwma as int,
        dt,
        cb.cbWindowSec as int,
        outAmtLoan,
        inAmtLoan,
        cb.cbBetaInWad as int
    );
    // Slow 24*W TVL EMA resists flash-deposit spoofing
    var nextTvlRef = dyn.tvlRefEma as int;
    val sTot = ledgers.sTotal as int;
    if (nextTvlRef == 0) {
        nextTvlRef = sTot;
    } else if (dt > 0 && cb.cbWindowSec > 0) {
        val slowWin = (cb.cbWindowSec as int) * 24;
        val decayRay = expNegRay(mulDivFloor(dt, RAY, slowWin));
        nextTvlRef = mulDivFloor(nextTvlRef, decayRay, RAY) + mulDivFloor(sTot, RAY - decayRay, RAY);
    }

    if (checkTrip && nextTvlRef > 0) {
        val limit = mulDivFloor(nextTvlRef, cb.cbGammaWad as int, WAD);
        if (newOut > limit) {
            return false;
        }
    }
    dyn.outflowEwma = newOut as uint128;
    dyn.tvlRefEma = nextTvlRef as uint128;
    dyn.lastCbTs = nowTs as uint32;
    return true;
}

// Independent collateral-side EWMA CB (oracle-independent; enforces 0-debt col withdrawals).
fun checkAndUpdateCbCol(
    mutate dyn: PoolDynamic,
    ledgers: PoolLedgers,
    cb: CbAndOracleParams,
    outAmtCol: int,
    inAmtCol: int,
    checkTrip: bool
): bool {
    var colDyn = dyn.colCb.load();
    val nowTs = blockchain.now();
    val dt = colDyn.lastCbTsCol == 0 ? 0 : maxInt(0, nowTs - (colDyn.lastCbTsCol as int));
    val newOut = computeEwmaOutflow(
        colDyn.outflowEwmaCol as int,
        dt,
        cb.cbWindowSec as int,
        outAmtCol,
        inAmtCol,
        cb.cbBetaInWad as int
    );
    var nextTvlRef = colDyn.tvlRefEmaCol as int;
    val cTot = ledgers.cTotal as int;
    if (nextTvlRef == 0) {
        nextTvlRef = cTot;
    } else if (dt > 0 && cb.cbWindowSec > 0) {
        val slowWin = (cb.cbWindowSec as int) * 24;
        val decayRay = expNegRay(mulDivFloor(dt, RAY, slowWin));
        nextTvlRef = mulDivFloor(nextTvlRef, decayRay, RAY) + mulDivFloor(cTot, RAY - decayRay, RAY);
    }
    if (checkTrip && nextTvlRef > 0) {
        val limit = mulDivFloor(nextTvlRef, cb.cbGammaWad as int, WAD);
        if (newOut > limit) {
            return false;
        }
    }
    colDyn.outflowEwmaCol = newOut as uint128;
    colDyn.tvlRefEmaCol = nextTvlRef as uint128;
    colDyn.lastCbTsCol = nowTs as uint32;
    dyn.colCb = colDyn.toCell();
    return true;
}

@inline
fun saveAllState(
    mutate st: PoolStorage,
    ledgers: PoolLedgers,
    extra: PoolExtraLedgers,
    dyn: PoolDynamic,
    esc: PoolEscrows,
    aux: PoolAuxiliary
) {
    st.state = PoolStateGroup {
        ledgers: ledgers.toCell(),
        extraLedgers: extra.toCell(),
        dynamic: dyn.toCell(),
    }.toCell();
    st.escrows = esc.toCell();
    st.aux = aux.toCell();
    st.save();
}

@inline
fun saveAllStateWithDynCell(
    mutate st: PoolStorage,
    ledgers: PoolLedgers,
    extra: PoolExtraLedgers,
    dynCell: Cell<PoolDynamic>,
    esc: PoolEscrows,
    aux: PoolAuxiliary
) {
    st.state = PoolStateGroup {
        ledgers: ledgers.toCell(),
        extraLedgers: extra.toCell(),
        dynamic: dynCell,
    }.toCell();
    st.escrows = esc.toCell();
    st.aux = aux.toCell();
    st.save();
}

@inline
fun saveEscrowsAndAux(mutate st: PoolStorage, esc: PoolEscrows, aux: PoolAuxiliary) {
    st.escrows = esc.toCell();
    st.aux = aux.toCell();
    st.save();
}

@inline
fun packWdNack(opId: uint64, isCol: bool, shares: uint128): cell {
    return beginCell()
        .storeUint(OP_WD_NACK, 32)
        .storeUint(opId, 64)
        .storeBool(isCol)
        .storeUint(shares, 128)
        .endCell();
}

@inline
fun packWdAck(opId: uint64, isCol: bool, shares: uint128): cell {
    return beginCell()
        .storeUint(OP_WD_ACK, 32)
        .storeUint(opId, 64)
        .storeBool(isCol)
        .storeUint(shares, 128)
        .endCell();
}

@inline
fun packSimpleOp(op: uint32, opId: uint64): cell {
    return beginCell()
        .storeUint(op, 32)
        .storeUint(opId, 64)
        .endCell();
}

// ============================================================
// Bounce Handler (TVM v12 RichBounce + Legacy 256-bit)
// ============================================================

fun onBouncedMessage(in: InMessageBounced) {
    if (in.valueCoins < MIN_OP_GAS_BOUNCE) { return; }
    if (in.bouncedBody.remainingBitsCount() < 32) { return; }
    var bs = in.bouncedBody;
    val tag = bs.preloadUint(32);
    var origSlice = bs;
    if (tag == 0xfffffffe) {
        // RichBounce: guard minimal header (tag 32 + bouncedByPhase 8 + exitCode 32 + 2 refs)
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
        op != OP_CREDIT_SUP &&
        op != OP_CREDIT_COL &&
        op != OP_BRW_COMMIT &&
        op != OP_JETTON_TRANSFER &&
        op != OP_REP_EXEC &&
        op != OP_LIQ_EXEC
    ) {
        return;
    }
    val (myWc, _) = parseStdAddress(contract.getAddress());
    val (sWc, _) = parseStdAddress(in.senderAddress);
    if (sWc != myWc) { return; }

    var st = PoolStorage.load();
    var cfg = loadPoolConfig(st.config);
    val addrs = cfg.addresses.load();
    val jettons = cfg.jettons.load();

    var sGrp = st.state.load();
    var ledgers = sGrp.ledgers.load();
    var extra = sGrp.extraLedgers.load();
    var dyn = sGrp.dynamic.load();
    var esc = st.escrows.load();
    var aux = st.aux.load();

    if (op == OP_CREDIT_SUP || op == OP_CREDIT_COL) {
        // Resolve actor-scoped escrowIn key. New credit bodies append ownerHash; legacy bodies
        // (shares only) fall back to a bounded sender-authenticated scan over escrowIn entries.
        var chosenKey: uint256 = 0;
        var haveKey = false;
        var loadedShares: uint128 = 0;
        if (origSlice.remainingBitsCount() >= 128) {
            loadedShares = origSlice.loadUint(128) as uint128;
        }
        if (origSlice.remainingBitsCount() >= 256) {
            val bodyOwnerHash = origSlice.loadUint(256);
            val key = processedOpKey(bodyOwnerHash, opId);
            val lookup = esc.escrowIn.get(key);
            if (lookup.isFound) {
                val cand = lookup.loadValue().load();
                val expectedPos = calcUserPosAddress(
                    addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, cand.ownerHash
                );
                if (
                    cand.opId == opId &&
                    cand.ownerHash == bodyOwnerHash &&
                    cand.shares == loadedShares &&
                    in.senderAddress == expectedPos
                ) {
                    chosenKey = key;
                    haveKey = true;
                }
            }
        }
        if (!haveKey) {
            var cur = esc.escrowIn.findFirst();
            var scanned = 0;
            while (cur.isFound && !haveKey && scanned < MAX_LEGACY_BOUNCE_SCAN) {
                val cand = cur.loadValue().load();
                if (cand.opId == opId) {
                    val expectedPos = calcUserPosAddress(
                        addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, cand.ownerHash
                    );
                    if (in.senderAddress == expectedPos) {
                        chosenKey = processedOpKey(cand.ownerHash, cand.opId);
                        haveKey = true;
                    }
                }
                cur = esc.escrowIn.iterateNext(cur);
                scanned += 1;
            }
        }
        if (!haveKey) { return; }
        val popped = esc.escrowIn.deleteAndGetDeleted(chosenKey);
        if (!popped.isFound) { return; }
        val e = popped.loadValue().load();
        val nowTs = blockchain.now();
        if (!e.isCol) {
            val available = (ledgers.sTotal as int) - (ledgers.bTotal as int);
            if ((e.amount as int) <= available && (e.shares as int) <= (ledgers.sShares as int)) {
                // Lean supply_bounce_h3 precondition enforced: amount <= sTotal - bTotal
                ledgers.sTotal = ((ledgers.sTotal as int) - (e.amount as int)) as uint128;
                ledgers.sShares = ((ledgers.sShares as int) - (e.shares as int)) as uint128;
                addRefund(mutate aux, mutate extra, false, e.fromHash, e.amount as int);
            } else {
                // Liquidity already lent out: preserve sTotal/sShares (bTotal <= sTotal holds) and quarantine claim
                assert(!esc.quarantine.exists(chosenKey)) throw ERR_DUPLICATE_OP;
                esc.quarantine.set(chosenKey, QuarantineEntry {
                    isCol: false,
                    ownerHash: e.ownerHash,
                    recipientHash: e.fromHash,
                    amount: e.amount,
                    shares: e.shares,
                    debtShares: 0,
                    kind: ESCROW_KIND_SUPPLY_BOUNCE,
                    posCommitted: true,
                    jwState: JW_STATE_BOUNCED,
                    createdAt: nowTs as uint32,
                    opId: e.opId,
                }.toCell());
            }
        } else {
            if ((e.amount as int) <= (ledgers.cTotal as int) && (e.shares as int) <= (extra.cShares as int)) {
                ledgers.cTotal = ((ledgers.cTotal as int) - (e.amount as int)) as uint128;
                extra.cShares = ((extra.cShares as int) - (e.shares as int)) as uint128;
                addRefund(mutate aux, mutate extra, true, e.fromHash, e.amount as int);
            } else {
                assert(!esc.quarantine.exists(chosenKey)) throw ERR_DUPLICATE_OP;
                esc.quarantine.set(chosenKey, QuarantineEntry {
                    isCol: true,
                    ownerHash: e.ownerHash,
                    recipientHash: e.fromHash,
                    amount: e.amount,
                    shares: e.shares,
                    debtShares: 0,
                    kind: ESCROW_KIND_SUPPLY_BOUNCE,
                    posCommitted: true,
                    jwState: JW_STATE_BOUNCED,
                    createdAt: nowTs as uint32,
                    opId: e.opId,
                }.toCell());
            }
        }
        saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
        return;
    }

    if (op == OP_BRW_COMMIT) {
        // Bounce of Pool -> UserPosition commit: new bodies append ownerHash after maxDebtShares
        var ownerHash: uint256 = 0;
        var haveOwner = false;
        if (origSlice.remainingBitsCount() >= 384 + 256) {
            origSlice.skipBits(384);
            ownerHash = origSlice.loadUint(256);
            haveOwner = true;
        }
        var key: uint256 = 0;
        var found = false;
        if (haveOwner) {
            val expectedPos = calcUserPosAddress(
                addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, ownerHash
            );
            if (in.senderAddress == expectedPos) {
                key = processedOpKey(ownerHash, opId);
                val lookup = esc.escrowOut.get(key);
                if (lookup.isFound) {
                    val cand = lookup.loadValue();
                    if (
                        cand.kind == OP_KIND_BRW &&
                        !cand.posCommitted &&
                        cand.jwState == JW_STATE_PRE_JW &&
                        cand.opId == opId
                    ) {
                        found = true;
                    }
                }
            }
        } else {
            // Legacy bounce body: bounded authenticate against stored recipientHash and require key match
            var cur = esc.escrowOut.findFirst();
            var scanned = 0;
            while (cur.isFound && !found && scanned < MAX_LEGACY_BOUNCE_SCAN) {
                val cand = cur.loadValue();
                if (cand.kind == OP_KIND_BRW && !cand.posCommitted && cand.jwState == JW_STATE_PRE_JW && cand.opId == opId) {
                    val expectedPos = calcUserPosAddress(
                        addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, cand.recipientHash
                    );
                    if (in.senderAddress == expectedPos) {
                        val keyCand = processedOpKey(cand.recipientHash, cand.opId);
                        if (esc.escrowOut.exists(keyCand)) {
                            key = keyCand;
                            found = true;
                        }
                    }
                }
                cur = esc.escrowOut.iterateNext(cur);
                scanned += 1;
            }
        }
        if (!found) { return; }
        val lookup = esc.escrowOut.get(key);
        if (!lookup.isFound) { return; }
        val e = lookup.loadValue();
        if (
            e.posCommitted ||
            e.kind != OP_KIND_BRW ||
            (ledgers.bTotal as int) < (e.amount as int) ||
            (ledgers.bShares as int) < (e.shares as int) ||
            (extra.accountedLExtra as int) < (e.amount as int)
        ) {
            return;
        }
        esc.escrowOut.delete(key);
        ledgers.bTotal = ((ledgers.bTotal as int) - (e.amount as int)) as uint128;
        ledgers.bShares = ((ledgers.bShares as int) - (e.shares as int)) as uint128;
        if (ledgers.bShares == 0 && (ledgers.bTotal as int) > 0) {
            clearGhostBorrowDebt(mutate st, mutate ledgers);
        }
        extra.accountedLExtra = ((extra.accountedLExtra as int) - (e.amount as int)) as uint128;
        rollbackCbOutflow(mutate dyn, e.amount as int);
        saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
        return;
    }

    if (op == OP_JETTON_TRANSFER) {
        // Strictly authenticate bounce sender = Pool's deterministic loan/collateral Jetton wallet
        if (in.senderAddress != jettons.loanJettonWallet && in.senderAddress != jettons.colJettonWallet) {
            return;
        }
        // Parse bounced TEP-74 transfer amount (orig body: op 32 | query_id 64 | amount coins ...)
        if (origSlice.remainingBitsCount() < 4) { return; }
        val coinsLen = origSlice.preloadUint(4) as int;
        if (origSlice.remainingBitsCount() < 4 + coinsLen * 8) { return; }
        val bouncedAmt = origSlice.loadCoins() as int;

        val mapped = aux.transferTags.get(opId);
        if (mapped.isFound) {
            val escrowKey = mapped.loadValue();
            val lookup = esc.escrowOut.get(escrowKey);
            if (!lookup.isFound) {
                aux.transferTags.delete(opId);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            val e = lookup.loadValue();
            val jwOk = e.isCol
                ? (in.senderAddress == jettons.colJettonWallet)
                : (in.senderAddress == jettons.loanJettonWallet);
            if (!jwOk || bouncedAmt != (e.amount as int)) { return; }
            aux.transferTags.delete(opId);
            esc.escrowOut.delete(escrowKey);
            if (e.isCol) {
                extra.accountedCExtra = extra.accountedCExtra >= e.amount ? (extra.accountedCExtra - e.amount) : 0;
            } else {
                extra.accountedLExtra = extra.accountedLExtra >= e.amount ? (extra.accountedLExtra - e.amount) : 0;
            }
            addRefund(mutate aux, mutate extra, e.isCol, e.recipientHash, e.amount as int);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }

        // Recovery for spoofed OP_JETTON_EXCESSES that popped escrowOut before the real bounce arrived.
        // Exact invariant: fresh entries live in recentSettled (keyed by tag); after TTL pruning
        // they move to settledArchive under the same tag. Either an authenticated bounce restores
        // EXACTLY ONE refund and deletes the entry (no second refund), or the timeout quarantine
        // path consumes it (never auto-refunds). Successful transfers never emit a bounce, so
        // they never receive a refund merely from retaining the recovery record.
        val rsLookup = extra.recentSettled.get(opId);
        if (rsLookup.isFound) {
            val rs = rsLookup.loadValue();
            val jwOk = rs.isCol
                ? (in.senderAddress == jettons.colJettonWallet)
                : (in.senderAddress == jettons.loanJettonWallet);
            if (!jwOk || bouncedAmt != (rs.amount as int)) { return; }
            extra.recentSettled.delete(opId);
            if (extra.settledArchive.exists(opId)) { extra.settledArchive.delete(opId); }
            if (aux.transferTags.exists(opId)) { aux.transferTags.delete(opId); }
            // accounted*Extra was already decremented when excesses popped escrowOut; addRefund restores liability.
            addRefund(mutate aux, mutate extra, rs.isCol, rs.ownerHash, rs.amount as int);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }
        val archLookup = extra.settledArchive.get(opId);
        if (archLookup.isFound) {
            val ae = archLookup.loadValue();
            val jwOk = ae.isCol
                ? (in.senderAddress == jettons.colJettonWallet)
                : (in.senderAddress == jettons.loanJettonWallet);
            if (!jwOk || bouncedAmt != (ae.amount as int)) { return; }
            extra.settledArchive.delete(opId);
            if (extra.recentSettled.exists(opId)) { extra.recentSettled.delete(opId); }
            if (aux.transferTags.exists(opId)) { aux.transferTags.delete(opId); }
            // Late authenticated bounce after TTL pruning:
            // - Collateral or entries created at the current skimSeq (no SKIM ran since creation)
            //   still have physical backing in the relevant jetton wallet -> full refund.
            // - Loan entries where a SKIM ran since creation (skimSeq > createdSkimSeq) may have
            //   swept the returned tokens into rReserve: refund min(rReserve, amount) and preserve
            //   any unrefunded residual in settledArchive with refreshed settledAt.
            if (ae.isCol || (extra.skimSeq as int) == (ae.createdSkimSeq as int)) {
                addRefund(mutate aux, mutate extra, ae.isCol, ae.ownerHash, ae.amount as int);
            } else {
                val cashAvail = maxInt(0, (ledgers.sTotal as int) + (ledgers.rReserve as int) - (ledgers.bTotal as int));
                val rCut = minInt(minInt(ledgers.rReserve as int, cashAvail), ae.amount as int);
                if (rCut > 0) {
                    ledgers.rReserve = ((ledgers.rReserve as int) - rCut) as uint128;
                    addRefund(mutate aux, mutate extra, false, ae.ownerHash, rCut);
                }
                if (rCut < (ae.amount as int)) {
                    var residual = ae;
                    residual.amount = ((ae.amount as int) - rCut) as uint128;
                    residual.settledAt = blockchain.now() as uint32;
                    extra.settledArchive.set(opId, residual);
                }
            }
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }
        return;
    }

    if (op == OP_REP_EXEC || op == OP_LIQ_EXEC) {
        // Bounce of Pool -> UserPosition repay/liquidation exec: O(1) lookup when targetOwnerHash
        // is appended (amount+bTotal+bShares=384 for REP; amount+minSeize=256 for LIQ), with bounded
        // legacy fallback scan otherwise.
        var key: uint256 = 0;
        var found = false;
        val skipBits = op == OP_REP_EXEC ? 384 : 256;
        if (origSlice.remainingBitsCount() >= skipBits + 256) {
            origSlice.skipBits(skipBits);
            val bodyTargetHash = origSlice.loadUint(256);
            val expectedPos = calcUserPosAddress(
                addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, bodyTargetHash
            );
            if (in.senderAddress == expectedPos) {
                val candKey = processedOpKey(bodyTargetHash, opId);
                val candLookup = esc.escrowLiq.get(candKey);
                if (candLookup.isFound) {
                    val cand = candLookup.loadValue();
                    if (cand.opId == opId && cand.targetOwnerHash == bodyTargetHash) {
                        key = candKey;
                        found = true;
                    }
                }
            }
        } else {
            var cur = esc.escrowLiq.findFirst();
            var scanned = 0;
            while (cur.isFound && !found && scanned < MAX_LEGACY_BOUNCE_SCAN) {
                val cand = cur.loadValue();
                if (cand.opId == opId) {
                    val expectedPos = calcUserPosAddress(
                        addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, cand.targetOwnerHash
                    );
                    if (in.senderAddress == expectedPos) {
                        key = processedOpKey(cand.targetOwnerHash, cand.opId);
                        found = true;
                    }
                }
                cur = esc.escrowLiq.iterateNext(cur);
                scanned += 1;
            }
        }
        if (!found) { return; }
        val lookup = esc.escrowLiq.get(key);
        if (!lookup.isFound) { return; }
        val e = lookup.loadValue();
        if ((extra.accountedLExtra as int) < (e.amount as int)) { return; }
        esc.escrowLiq.delete(key);
        extra.accountedLExtra = ((extra.accountedLExtra as int) - (e.amount as int)) as uint128;
        addRefund(mutate aux, mutate extra, false, e.payerHash, e.amount as int);
        saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
        return;
    }
}

fun handleWithdrawReserve(
    mutate body: slice,
    sender: address,
    opId: uint64
) {
    var st = PoolStorage.load();
    val cfg = loadPoolConfig(st.config);
    val addrs = cfg.addresses.load();
    val jettons = cfg.jettons.load();
    assert(sender == addrs.guardianAddr) throw ERR_UNAUTHORIZED;
    assert(jettons.walletsLocked) throw ERR_UNAUTHORIZED;
    assert(!st.haltedInsolvent) throw ERR_PAUSED;
    var esc = st.escrows.load();
    assert(esc.quarantine.isEmpty()) throw ERR_QUARANTINE_NOT_EMPTY;
    val recipient = body.loadAddress();
    val amount = body.loadCoins() as int;
    body.assertEnd();
    val (recWc, recHash) = parseStdAddress(recipient);
    assert(recWc == 0) throw ERR_INVALID_PARAM;
    assert(amount > 0) throw ERR_ZERO_AMOUNT;
    var aux = st.aux.load();
    // Domain-separated replay key: user-triggerable op keys are
    // sha256(ownerHash || opId) (320 bits), so prefixing the withdraw opcode
    // (352-bit preimage) prevents a user op with the same (recipientHash, opId)
    // from poisoning processedOps and blocking timelocked reserve withdrawals.
    val opKey = sha256_1b_u(
        beginCell()
            .storeUint(OP_POOL_WITHDRAW_RESERVE, 32)
            .storeUint(recHash, 256)
            .storeUint(opId, 64)
    );
    assert(!aux.processedOps.exists(opKey)) throw ERR_DUPLICATE_OP;
    var sGrp = st.state.load();
    var ledgers = sGrp.ledgers.load();
    var extra = sGrp.extraLedgers.load();
    var dyn = sGrp.dynamic.load();
    accrueIrm(mutate ledgers, mutate dyn, cfg.params);
    val (withdrawable, _minCushion) = calcReserveCushion(
        ledgers.rReserve as int,
        ledgers.bTotal as int,
        extra.reserveWithdrawnCumulative as int
    );
    val cashAvail = maxInt(0, (ledgers.sTotal as int) + (ledgers.rReserve as int) - (ledgers.bTotal as int));
    val effectiveWithdrawable = minInt(withdrawable, cashAvail);
    assert(amount <= effectiveWithdrawable) throw ERR_INSUFFICIENT_LIQUIDITY;
    ledgers.rReserve = ((ledgers.rReserve as int) - amount) as uint128;
    extra.reserveWithdrawnCumulative = clampUint128(
        (extra.reserveWithdrawnCumulative as int) + amount
    );
    addRefund(mutate aux, mutate extra, false, recHash, amount);
    aux.processedOps.set(opKey, 1);
    aux.processedCount = ((aux.processedCount as int) + 1) as uint32;
    saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
}

// ============================================================
// Main Internal Message Dispatcher
// ============================================================

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty() || body.remainingBitsCount() < 96) {
        return;
    }
    val opPre = body.preloadUint(32) as uint32;

    // R-1: reject unknown opcodes and enforce calibrated ingress floors BEFORE
    // PoolStorage.load()/loadPoolConfig(), so dust spam cannot force storage parsing.
    if (opPre == OP_LIQ_SETTLE) {
        assert(in.valueCoins >= MIN_OP_GAS_POOL_2PC) throw ERR_INSUFFICIENT_GAS;
    } else if (opPre == OP_BRW_REQ) {
        assert(in.valueCoins >= MIN_OP_GAS_POOL_2PC) throw ERR_INSUFFICIENT_GAS;
    } else if (opPre == OP_JETTON_TRANSFER_NOTIFICATION) {
        // NEVER throw before refunding received Jettons (gas handling is inside the safe path).
    } else if (opPre == OP_JETTON_EXCESSES) {
        assert(in.valueCoins >= MIN_OP_GAS_EXCESSES) throw ERR_INSUFFICIENT_GAS;
    } else if (opPre == OP_LOCK_EXPIRED_NOTIFY) {
        assert(in.valueCoins >= MIN_OP_GAS_LOCK_NOTIFY) throw ERR_INSUFFICIENT_GAS;
    } else if (
        (opPre as int) >= (OP_POOL_CLAIM_REFUND as int) &&
        (opPre as int) <= (OP_POOL_WITHDRAW_RESERVE as int)
    ) {
        if (opPre == OP_POOL_CLAIM_REFUND) {
            assert(in.valueCoins >= MIN_OP_GAS_CLAIM) throw ERR_INSUFFICIENT_GAS;
        } else if (opPre == OP_POOL_UPDATE_ORACLE_ROOT) {
            assert(in.valueCoins >= MIN_OP_GAS_POOL_ORACLE) throw ERR_INSUFFICIENT_GAS;
        } else {
            assert(in.valueCoins >= MIN_OP_GAS_ADMIN) throw ERR_INSUFFICIENT_GAS;
        }
    } else if (opPre == OP_BRW_RELEASE) {
        assert(in.valueCoins >= MIN_OP_GAS_REP) throw ERR_INSUFFICIENT_GAS;
    } else if (
        opPre == OP_WD_COL_REQ ||
        opPre == OP_WD_SUP_REQ ||
        opPre == OP_CREDIT_ACK ||
        opPre == OP_EMERGENCY_EXIT_REQ ||
        opPre == OP_BRW_ABORT ||
        opPre == OP_REP_SETTLE
    ) {
        assert(in.valueCoins >= MIN_OP_GAS_POOL_2PC) throw ERR_INSUFFICIENT_GAS;
    } else {
        throw 0xffff;
    }

    var st = PoolStorage.load();
    val (op, opId) = parseHeader(mutate body);

    if (op == OP_POOL_WITHDRAW_RESERVE) {
        handleWithdrawReserve(mutate body, in.senderAddress, opId);
        return;
    }

    var cfg = loadPoolConfig(st.config);
    val addrs = cfg.addresses.load();
    var jettons = cfg.jettons.load();
    val (myWc, _) = parseStdAddress(contract.getAddress());

    // --------------------------------------------------------
    // 1. One-time Jetton wallet initialization (deployer only)
    // --------------------------------------------------------
    if (op == OP_POOL_SET_JETTON_WALLETS) {
        assert(!jettons.walletsLocked) throw ERR_ALREADY_INITIALIZED;
        assert(in.senderAddress == addrs.deployerAddr) throw ERR_UNAUTHORIZED;
        val loanJW = body.loadAddress();
        val colJW = body.loadAddress();
        assert(loanJW != colJW) throw ERR_INVALID_PARAM;
        val derivCell = body.loadRef();
        body.assertEnd();
        val deriv = parseJettonDerivation(derivCell);
        assert((derivLayout(deriv.loanLayout) as int) <= 1 && (derivLayout(deriv.colLayout) as int) <= 1) throw ERR_INVALID_PARAM;
        val expectedLoanJW = calcExpectedJettonWallet(
            contract.getAddress(),
            deriv.loanJettonMaster,
            deriv.loanWalletCode,
            derivSilent(deriv.loanLayout, deriv.hasSilentBounceFlag),
            derivLayout(deriv.loanLayout)
        );
        val expectedColJW = calcExpectedJettonWallet(
            contract.getAddress(),
            deriv.colJettonMaster,
            deriv.colWalletCode,
            derivSilent(deriv.colLayout, deriv.hasSilentBounceFlag),
            derivLayout(deriv.colLayout)
        );
        assert(loanJW == expectedLoanJW) throw ERR_INVALID_PARAM;
        assert(colJW == expectedColJW) throw ERR_INVALID_PARAM;
        jettons.loanJettonWallet = loanJW;
        jettons.colJettonWallet = colJW;
        jettons.walletsLocked = true;
        jettons.derivation = deriv.toCell();
        cfg.jettons = jettons.toCell();
        st.config = cfg.toCell();
        st.save();
        return;
    }

    // --------------------------------------------------------
    // 2. TEP-74 OP_JETTON_EXCESSES (tag-bound pop of escrowOut)
    // --------------------------------------------------------
    if (op == OP_JETTON_EXCESSES) {
        assert(jettons.walletsLocked) throw ERR_UNAUTHORIZED;
        var aux = st.aux.load();
        val mapped = aux.transferTags.get(opId);
        if (!mapped.isFound) {
            return; // ignore stray/unbound excesses safely
        }
        val escrowKey = mapped.loadValue();
        var esc = st.escrows.load();
        val lookup = esc.escrowOut.get(escrowKey);
        if (!lookup.isFound) {
            // Keep tag->escrowKey while opId is tracked for bounce recovery; drop stale mappings.
            val extra = st.state.load().extraLedgers.load();
            if (!extra.recentSettled.exists(opId) && !extra.settledArchive.exists(opId)) {
                aux.transferTags.delete(opId);
                st.aux = aux.toCell();
                st.save();
            }
            return;
        }
        val e = lookup.loadValue();
        if (!e.posCommitted || e.jwState != JW_STATE_SENT) {
            return; // never pop uncommitted / already-transitioned escrowOut
        }
        val deriv = jettons.derivation.load();
        val recAddr = address.fromWorkchainAndHash(myWc, e.recipientHash);
        val expectedJW = e.isCol
            ? calcExpectedJettonWallet(
                recAddr,
                deriv.colJettonMaster,
                deriv.colWalletCode,
                derivSilent(deriv.colLayout, deriv.hasSilentBounceFlag),
                derivLayout(deriv.colLayout)
            )
            : calcExpectedJettonWallet(
                recAddr,
                deriv.loanJettonMaster,
                deriv.loanWalletCode,
                derivSilent(deriv.loanLayout, deriv.hasSilentBounceFlag),
                derivLayout(deriv.loanLayout)
            );
        assert(in.senderAddress == expectedJW) throw ERR_UNAUTHORIZED;

        var sGrp = st.state.load();
        val ledgers = sGrp.ledgers.load();
        var extra = sGrp.extraLedgers.load();
        val dyn = sGrp.dynamic.load();
        val nowTs = blockchain.now();
        val prunedNow = pruneRecentSettled(mutate extra, nowTs as int);
        pruneSettledArchive(mutate extra, nowTs as int, 16);
        // Record bounded-TTL bounce-recovery entry; a later authenticated OP_JETTON_TRANSFER bounce
        // restores the user's refund even if excesses was spoofed by a third party.
        extra.recentSettled.set(opId, RecentSettledEntry {
            tag: opId,
            isCol: e.isCol,
            ownerHash: e.recipientHash,
            amount: e.amount,
            settledAt: nowTs as uint32,
            escrowKey: escrowKey,
            createdSkimSeq: e.createdSkimSeq,
        });
        // Archive is populated lazily on recentSettled TTL pruning (keeps hot-path state
        // baseline-identical for the gas guardrail; recovery survives past 120s).
        esc.escrowOut.delete(escrowKey);
        aux.transferTags.delete(opId);
        if (e.isCol) {
            extra.accountedCExtra = extra.accountedCExtra >= e.amount ? (extra.accountedCExtra - e.amount) : 0;
        } else {
            extra.accountedLExtra = extra.accountedLExtra >= e.amount ? (extra.accountedLExtra - e.amount) : 0;
        }
        saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
        return;
    }

    // --------------------------------------------------------
    // 3. Oracle & Guardian Governance Handlers
    // --------------------------------------------------------
    if (op == OP_POOL_UPDATE_ORACLE_ROOT) {
        assert(in.senderAddress == addrs.oracleAddr) throw ERR_UNAUTHORIZED;
        val epochId = body.loadUint(64) as uint64;
        val epochTs = body.loadUint(32) as uint32;
        val epochPriceRoot = body.loadUint(256) as uint256;
        var sGrp = st.state.load();
        val ledgers = sGrp.ledgers.load();
        val extra = sGrp.extraLedgers.load();
        var dyn = sGrp.dynamic.load();
        assert(epochId > dyn.epochId) throw ERR_ORACLE_EPOCH_OLD;
        assert((epochTs as int) >= (dyn.epochTs as int)) throw ERR_ORACLE_EPOCH_OLD;
        assert((epochTs as int) <= blockchain.now() + 30) throw ERR_ORACLE_STALE;
        dyn.epochId = epochId;
        dyn.epochTs = epochTs;
        dyn.epochPriceRoot = epochPriceRoot;
        sGrp.dynamic = dyn.toCell();
        st.state = sGrp.toCell();
        st.save();
        return;
    }

    if (op == OP_POOL_SET_PAUSE) {
        assert(in.senderAddress == addrs.guardianAddr) throw ERR_UNAUTHORIZED;
        val newPaused = body.loadBool();
        // R-5: on unpause, reset the bad-debt auto-pause baseline to cumulative socialized
        // bad debt so previously handled bad debt cannot immediately re-trip the pause.
        if (!newPaused) {
            var sGrp = st.state.load();
            val ledgers = sGrp.ledgers.load();
            var extra = sGrp.extraLedgers.load();
            extra.badDebtPauseBaseline = ledgers.badDebtSocialized;
            sGrp.extraLedgers = extra.toCell();
            st.state = sGrp.toCell();
        }
        st.paused = newPaused;
        st.save();
        return;
    }

    if (op == OP_POOL_UPDATE_PARAMS) {
        assert(in.senderAddress == addrs.guardianAddr) throw ERR_UNAUTHORIZED;
        val params = cfg.params.load();
        val newLltv = body.loadUint(128) as uint128;
        val newHfTarget = body.loadUint(128) as uint128;
        val newHfCrit = body.loadUint(128) as uint128;
        val newLifMin = body.loadUint(128) as uint128;
        val newLifMax = body.loadUint(128) as uint128;
        val newResFactor = body.loadUint(128) as uint128;

        var risk = params.risk.load();
        var irm1 = params.irm1.load();
        val cbParams = params.cb.load();
        // Strict safety bounds
        assert((newLltv as int) >= 100000000000000000 && (newLltv as int) <= 960000000000000000) throw ERR_INVALID_PARAM;
        assert((newHfTarget as int) > WAD && (newHfTarget as int) <= 1500000000000000000) throw ERR_INVALID_PARAM;
        assert((newHfCrit as int) > 0 && (newHfCrit as int) < WAD) throw ERR_INVALID_PARAM;
        assert((newLifMin as int) >= WAD && (newLifMin as int) <= (newLifMax as int)) throw ERR_INVALID_PARAM;
        assert((newLifMax as int) <= 1250000000000000000) throw ERR_INVALID_PARAM;
        val lifSolvCap = mulDivFloor(WAD - (risk.epsilonWad as int), WAD, newLltv as int);
        assert((newLifMax as int) <= lifSolvCap) throw ERR_INVALID_PARAM;
        assert((newHfTarget as int) > mulDivFloor(newLifMax as int, newLltv as int, WAD)) throw ERR_INVALID_PARAM;
        val deltaMaxLiq = cbParams.deltaMaxLiqWad as int;
        assert((WAD + deltaMaxLiq) * WAD < (newHfTarget as int) * (WAD - deltaMaxLiq)) throw ERR_INVALID_PARAM;
        assert((newResFactor as int) <= 500000000000000000) throw ERR_INVALID_PARAM;

        var sGrp = st.state.load();
        var ledgers = sGrp.ledgers.load();
        var dyn = sGrp.dynamic.load();
        accrueIrm(mutate ledgers, mutate dyn, cfg.params);

        risk.lltvWad = newLltv;
        risk.hfTargetWad = newHfTarget;
        risk.hfCritWad = newHfCrit;
        risk.lifMinWad = newLifMin;
        risk.lifMaxWad = newLifMax;
        irm1.reserveFactorWad = newResFactor;
        var nextParams = params;
        nextParams.risk = risk.toCell();
        nextParams.irm1 = irm1.toCell();
        cfg.params = nextParams.toCell();
        st.config = cfg.toCell();
        sGrp.ledgers = ledgers.toCell();
        sGrp.dynamic = dyn.toCell();
        st.state = sGrp.toCell();
        st.save();
        return;
    }

    if (op == OP_POOL_RECONCILE_QUARANTINE) {
        assert(in.senderAddress == addrs.guardianAddr) throw ERR_UNAUTHORIZED;
        val targetOpId = body.loadUint(64) as uint64;
        val ownerHash = body.loadUint(256) as uint256;
        val toRefund = body.loadBool();
        val qKey = processedOpKey(ownerHash, targetOpId);
        var sGrp = st.state.load();
        var ledgers = sGrp.ledgers.load();
        var extra = sGrp.extraLedgers.load();
        val dyn = sGrp.dynamic.load();
        var esc = st.escrows.load();
        var aux = st.aux.load();
        val popped = esc.quarantine.deleteAndGetDeleted(qKey);
        assert(popped.isFound) throw ERR_DUPLICATE_OP;
        val q = popped.loadValue().load();
        assert(q.ownerHash == ownerHash) throw ERR_UNAUTHORIZED;
        if (q.kind == ESCROW_KIND_SUPPLY_BOUNCE) {
            // Credit-bounce quarantine: ledger totals were preserved at bounce time.
            // Both refund and forfeit (toRefund == false) require symmetric share + asset
            // unwinding so sShares/cShares can never be burned without reducing sTotal/cTotal
            // (prevents LP share-price jumps or sTotal > 0 with sShares == 0).
            if (q.isCol) {
                assert((q.amount as int) <= (ledgers.cTotal as int) && (q.shares as int) <= (extra.cShares as int))
                    throw ERR_INSUFFICIENT_LIQUIDITY;
                ledgers.cTotal = ((ledgers.cTotal as int) - (q.amount as int)) as uint128;
                extra.cShares = ((extra.cShares as int) - (q.shares as int)) as uint128;
                if (toRefund) {
                    addRefund(mutate aux, mutate extra, true, q.recipientHash, q.amount as int);
                }
            } else {
                val available = (ledgers.sTotal as int) - (ledgers.bTotal as int);
                assert((q.amount as int) <= available && (q.shares as int) <= (ledgers.sShares as int))
                    throw ERR_INSUFFICIENT_LIQUIDITY;
                ledgers.sTotal = ((ledgers.sTotal as int) - (q.amount as int)) as uint128;
                ledgers.sShares = ((ledgers.sShares as int) - (q.shares as int)) as uint128;
                if (toRefund) {
                    addRefund(mutate aux, mutate extra, false, q.recipientHash, q.amount as int);
                }
            }
            sGrp.ledgers = ledgers.toCell();
            sGrp.extraLedgers = extra.toCell();
            st.state = sGrp.toCell();
            st.escrows = esc.toCell();
            st.aux = aux.toCell();
            st.save();
            return;
        }
        if (q.isCol) {
            extra.accountedCExtra = extra.accountedCExtra >= q.amount ? (extra.accountedCExtra - q.amount) : 0;
        } else {
            extra.accountedLExtra = extra.accountedLExtra >= q.amount ? (extra.accountedLExtra - q.amount) : 0;
        }
        if (toRefund) {
            // Transfer confirmed reverted: credit pull-claimable refund
            addRefund(mutate aux, mutate extra, q.isCol, q.recipientHash, q.amount as int);
        }
        saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
        return;
    }

    if (op == OP_POOL_SKIM_EXCESS) {
        assert(in.senderAddress == addrs.guardianAddr) throw ERR_UNAUTHORIZED;
        assert(jettons.walletsLocked) throw ERR_UNAUTHORIZED;
        var esc = st.escrows.load();
        var sGrp = st.state.load();
        var ledgers = sGrp.ledgers.load();
        var extra = sGrp.extraLedgers.load();
        val dyn = sGrp.dynamic.load();
        var aux = st.aux.load();
        val nowTs = blockchain.now();
        var prunedTotal = 0;
        var prunePasses = 0;
        while (prunePasses < 4) {
            prunedTotal += pruneRecentSettled(mutate extra, nowTs as int);
            prunePasses += 1;
        }
        // R-2/R-3: bounded incremental archive pruning (up to 64 expired entries on SKIM).
        // settledArchive is TTL-bounded and NEVER required to be empty for SKIM.
        pruneSettledArchive(mutate extra, nowTs as int, 64);
        assert(
            esc.escrowIn.isEmpty() &&
            esc.escrowOut.isEmpty() &&
            esc.escrowLiq.isEmpty() &&
            esc.quarantine.isEmpty()
        ) throw ERR_QUARANTINE_NOT_EMPTY;
        if (!extra.recentSettled.isEmpty()) {
            if (prunedTotal > 0) {
                // L-1: bounded pruning removed at most 64 stale entries this call.
                // Persist progress and return cleanly so repeated SKIM calls drain large
                // recentSettled maps instead of reverting all prunes on one call.
                sGrp.extraLedgers = extra.toCell();
                st.state = sGrp.toCell();
                st.save();
                return;
            }
            throw ERR_QUARANTINE_NOT_EMPTY;
        }
        val excessAmount = body.loadCoins() as int;
        val actualBalanceL = body.loadCoins() as int;
        val isCol = body.loadBool();
        val attestedLoanJW = body.loadAddress();
        body.assertEnd();
        assert(excessAmount > 0) throw ERR_ZERO_AMOUNT;
        // Explicitly enforce Loan (L) side only — NEVER collateral C
        assert(!isCol) throw ERR_INVALID_PARAM;
        assert(attestedLoanJW == jettons.loanJettonWallet) throw ERR_INVALID_PARAM;
        // Guardian-attested Loan balance must cover all senior claims + new reserve + skim
        val requiredL = (ledgers.sTotal as int) - (ledgers.bTotal as int)
            + (ledgers.rReserve as int) + (extra.accountedLExtra as int) + excessAmount;
        assert(actualBalanceL >= requiredL) throw ERR_INSUFFICIENT_LIQUIDITY;
        // Strictly into R_reserve (never distorts S_total/S_shares or C_total/C_shares)
        ledgers.rReserve = clampUint128((ledgers.rReserve as int) + excessAmount);
        assert((extra.skimSeq as int) < 0xffffffff) throw ERR_OVERFLOW_GUARD;
        extra.skimSeq = ((extra.skimSeq as int) + 1) as uint32;
        sGrp.ledgers = ledgers.toCell();
        sGrp.extraLedgers = extra.toCell();
        st.state = sGrp.toCell();
        st.aux = aux.toCell();
        st.save();
        return;
    }

    // --------------------------------------------------------
    // 3b. Guardian-only O(1) silent-bounce recovery (strict attestation)
    // --------------------------------------------------------
    if (op == OP_POOL_RECOVER_SILENT_BOUNCE) {
        assert(in.senderAddress == addrs.guardianAddr) throw ERR_UNAUTHORIZED;
        val tag = body.loadUint(64) as uint64;
        body.assertEnd();
        var sGrp = st.state.load();
        var ledgers = sGrp.ledgers.load();
        var extra = sGrp.extraLedgers.load();
        val dyn = sGrp.dynamic.load();
        var esc = st.escrows.load();
        var aux = st.aux.load();
        var found = false;
        var fromRecent = false;
        var entry = RecentSettledEntry {
            tag: 0,
            isCol: false,
            ownerHash: 0,
            amount: 0,
            settledAt: 0,
            escrowKey: 0,
            createdSkimSeq: 0,
        };
        val recLookup = extra.recentSettled.get(tag);
        if (recLookup.isFound) {
            entry = recLookup.loadValue();
            extra.recentSettled.delete(tag);
            if (extra.settledArchive.exists(tag)) { extra.settledArchive.delete(tag); }
            fromRecent = true;
            found = true;
        } else {
            val archLookup = extra.settledArchive.get(tag);
            if (archLookup.isFound) {
                entry = archLookup.loadValue();
                extra.settledArchive.delete(tag);
                if (extra.recentSettled.exists(tag)) { extra.recentSettled.delete(tag); }
                found = true;
            }
        }
        assert(found) throw ERR_DUPLICATE_OP;
        if (aux.transferTags.exists(tag)) { aux.transferTags.delete(tag); }
        // SKIM requires recentSettled.isEmpty(), so recentSettled entries always receive a full
        // refund. Archived loan entries created before a SKIM (skimSeq > createdSkimSeq) are
        // capped by live rReserve; never delete on rReserve == 0 and preserve any residual.
        if (fromRecent || entry.isCol || (extra.skimSeq as int) == (entry.createdSkimSeq as int)) {
            addRefund(mutate aux, mutate extra, entry.isCol, entry.ownerHash, entry.amount as int);
        } else {
            val cashAvail = maxInt(0, (ledgers.sTotal as int) + (ledgers.rReserve as int) - (ledgers.bTotal as int));
            val rCut = minInt(minInt(ledgers.rReserve as int, cashAvail), entry.amount as int);
            assert(rCut > 0) throw ERR_INSUFFICIENT_LIQUIDITY;
            ledgers.rReserve = ((ledgers.rReserve as int) - rCut) as uint128;
            addRefund(mutate aux, mutate extra, false, entry.ownerHash, rCut);
            if (rCut < (entry.amount as int)) {
                entry.amount = ((entry.amount as int) - rCut) as uint128;
                entry.settledAt = blockchain.now() as uint32;
                extra.settledArchive.set(tag, entry);
            }
        }
        saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
        return;
    }

    // --------------------------------------------------------
    // 4. Pull-claimable refund withdrawal
    // --------------------------------------------------------
    if (op == OP_POOL_CLAIM_REFUND) {
        assert(jettons.walletsLocked) throw ERR_UNAUTHORIZED;
        assert(in.valueCoins >= MIN_OP_GAS_CLAIM) throw ERR_INSUFFICIENT_GAS;
        val isCol = body.loadBool();
        val (sWc, sHash) = parseStdAddress(in.senderAddress);
        assert(sWc == myWc) throw ERR_UNAUTHORIZED;
        var sGrp = st.state.load();
        val ledgers = sGrp.ledgers.load();
        var extra = sGrp.extraLedgers.load();
        val dyn = sGrp.dynamic.load();
        var esc = st.escrows.load();
        var aux = st.aux.load();

        val popped = isCol
            ? aux.refundC.deleteAndGetDeleted(sHash)
            : aux.refundL.deleteAndGetDeleted(sHash);
        assert(popped.isFound) throw ERR_ZERO_AMOUNT;
        val amt = popped.loadValue();
        assert(amt > 0) throw ERR_ZERO_AMOUNT;
        val opKey = processedOpKey(sHash, opId);
        assert(!aux.processedOps.exists(opKey)) throw ERR_DUPLICATE_OP;
        if (!esc.escrowOut.isEmpty()) {
            assert(!esc.escrowOut.exists(opKey)) throw ERR_DUPLICATE_OP;
        }
        aux.processedOps.set(opKey, 1);
        aux.processedCount = ((aux.processedCount as int) + 1) as uint32;
        val tag = allocateTransferTag(mutate aux, extra, opKey, amt as int, in.createdLt);

        // Move from refund into escrowOut for unified excesses/bounce tracking
        esc.escrowOut.set(opKey, EscrowOutEntry {
            isCol: isCol,
            recipientHash: sHash,
            amount: amt,
            shares: 0,
            kind: ESCROW_KIND_REFUND,
            posCommitted: true,
            jwState: JW_STATE_SENT,
            createdAt: blockchain.now() as uint32,
            createdSkimSeq: extra.skimSeq,
            opId: opId,
        });
        saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
        reservePreFunded(in.valueCoins);
        val jw = isCol ? jettons.colJettonWallet : jettons.loanJettonWallet;
        sendJettonTransfer(jw, tag, amt as int, in.senderAddress, JETTON_TRANSFER_GAS, SEND_MODE_REGULAR);
        val excessMsg = createMessage({
            bounce: BounceMode.NoBounce,
            value: 0,
            dest: in.senderAddress,
        });
        excessMsg.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
        return;
    }

    // --------------------------------------------------------
    // 5. Lock-expired notification (moves escrowOut -> quarantine)
    // --------------------------------------------------------
    if (op == OP_LOCK_EXPIRED_NOTIFY) {
        val ownerHash = body.loadUint(256) as uint256;
        val expectedPos = calcUserPosAddress(
            addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, ownerHash
        );
        val params = cfg.params.load();
        val cb = params.cb.load();
        val opKey = processedOpKey(ownerHash, opId);
        var esc = st.escrows.load();
        val lookup = esc.escrowOut.get(opKey);
        if (!lookup.isFound) {
            // Permissionless timeout recovery ONLY handles genuine in-flight escrowLiq entries.
            // Settled transfers (recentSettled/settledArchive) are NEVER scanned or moved to
            // quarantine here: recovery is strictly guardian-attested via
            // OP_POOL_RECOVER_SILENT_BOUNCE (O(1) by tag), eliminating false-quarantine griefing.
            val liqLookup = esc.escrowLiq.get(opKey);
            if (liqLookup.isFound) {
                var sGrp = st.state.load();
                var ledgers = sGrp.ledgers.load();
                var extra = sGrp.extraLedgers.load();
                var dyn = sGrp.dynamic.load();
                var aux = st.aux.load();
                val le = liqLookup.loadValue();
                assert(le.targetOwnerHash == ownerHash) throw ERR_UNAUTHORIZED;
                assert(blockchain.now() >= (le.createdAt as int) + (cb.tLockSec as int)) throw ERR_LOCK_NOT_EXPIRED;
                if ((extra.accountedLExtra as int) < (le.amount as int)) { return; }
                esc.escrowLiq.delete(opKey);
                extra.accountedLExtra = ((extra.accountedLExtra as int) - (le.amount as int)) as uint128;
                addRefund(mutate aux, mutate extra, false, le.payerHash, le.amount as int);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            return;
        }
        val e = lookup.loadValue();
        assert(e.opId == opId) throw ERR_UNAUTHORIZED;
        // Uncommitted borrow timeouts are only valid from the deterministic UserPosition and rollback cleanly
        if (e.kind == OP_KIND_BRW && !e.posCommitted && e.jwState == JW_STATE_PRE_JW) {
            assert(in.senderAddress == expectedPos) throw ERR_UNAUTHORIZED;
            esc.escrowOut.delete(opKey);
            var sGrp = st.state.load();
            var ledgers = sGrp.ledgers.load();
            var extra = sGrp.extraLedgers.load();
            var dyn = sGrp.dynamic.load();
            if (
                (ledgers.bTotal as int) < (e.amount as int) ||
                (ledgers.bShares as int) < (e.shares as int) ||
                (extra.accountedLExtra as int) < (e.amount as int)
            ) {
                return;
            }
            ledgers.bTotal = ((ledgers.bTotal as int) - (e.amount as int)) as uint128;
            ledgers.bShares = ((ledgers.bShares as int) - (e.shares as int)) as uint128;
            extra.accountedLExtra = ((extra.accountedLExtra as int) - (e.amount as int)) as uint128;
            rollbackCbOutflow(mutate dyn, e.amount as int);
            var aux = st.aux.load();
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }
        // Require sender == deterministic UserPosition OR timeout elapsed
        if (in.senderAddress != expectedPos) {
            assert(blockchain.now() >= (e.createdAt as int) + (cb.tLockSec as int)) throw ERR_LOCK_NOT_EXPIRED;
        }
        // Move to quarantine WITHOUT blindly re-minting shares! accounted_*_extra unchanged.
        esc.escrowOut.delete(opKey);
        if (!esc.quarantine.isEmpty()) {
            assert(!esc.quarantine.exists(opKey)) throw ERR_DUPLICATE_OP;
        }
        val isBorrow = e.kind == OP_KIND_BRW;
        esc.quarantine.set(opKey, QuarantineEntry {
            isCol: e.isCol,
            ownerHash: ownerHash,
            recipientHash: e.recipientHash,
            amount: e.amount,
            shares: isBorrow ? 0 : e.shares,
            debtShares: isBorrow ? e.shares as uint128 : 0,
            kind: e.kind,
            posCommitted: e.posCommitted,
            jwState: e.jwState,
            createdAt: e.createdAt,
            opId: e.opId,
        }.toCell());
        st.escrows = esc.toCell();
        st.save();
        return;
    }

    // --------------------------------------------------------
    // 6. Incoming TEP-74 transfer_notification (Supply / DepositCol / Repay / Liquidate)
    //    CRITICAL: never throw after receiving Jettons — reject into refund!
    // --------------------------------------------------------
    if (op == OP_JETTON_TRANSFER_NOTIFICATION) {
        assert(jettons.walletsLocked) throw ERR_UNAUTHORIZED;
        val isColWallet = in.senderAddress == jettons.colJettonWallet;
        val isLoanWallet = in.senderAddress == jettons.loanJettonWallet;
        assert(isColWallet || isLoanWallet) throw ERR_UNAUTHORIZED;
        validateIrmConfig(cfg.params);

        // Safe outer notification header parse (never throw after receipt).
        val (amtOk, amount) = tryLoadCoinsSafe(mutate body);
        if (!amtOk) { return; }
        val (fromOk, fromAddr) = tryLoadStdAddressSafe(mutate body);
        if (!fromOk) { return; }
        if (body.remainingBitsCount() < 1) { return; }
        val isRef = body.loadBool();
        if (isRef && body.remainingRefsCount() < 1) { return; }
        var fwd = isRef ? body.loadRef().beginParse() : body;
        val (fromWc, fromHash) = parseStdAddress(fromAddr);

        var sGrp = st.state.load();
        var ledgers = sGrp.ledgers.load();
        var extra = sGrp.extraLedgers.load();
        var dyn = sGrp.dynamic.load();
        var esc = st.escrows.load();
        var aux = st.aux.load();

        // C-M1: never throw after receiving Jettons. A non-basechain from address
        // routes into the pull-claimable refund ledger keyed by sender hash
        // (claim is basechain-gated) instead of trapping the Jettons.
        if (fromWc != myWc) {
            addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }

        // Insufficient gas => refund actual sender cleanly, never dispatch outbound work
        if ((in.valueCoins as int) < (MIN_OP_GAS_SUPPLY as int)) {
            addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }
        if (amount <= 0 || fwd.remainingBitsCount() < 72) {
            addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }
        val subop = fwd.loadUint(8) as uint8;
        val userOpId = fwd.loadUint(64) as uint64;

        if (subop == SUBOP_SUPPLY || subop == SUBOP_DEPOSIT_COL) {
            val wantCol = subop == SUBOP_DEPOSIT_COL;
            var onBehalf = fromAddr;
            if (fwd.remainingBitsCount() > 0) {
                if (fwd.remainingBitsCount() < 267) {
                    addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                    saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                    return;
                }
                val (obOk, obAddr) = tryLoadStdAddressSafe(mutate fwd);
                if (!obOk) {
                    addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                    saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                    return;
                }
                onBehalf = obAddr;
            }
            val (onBehalfWc, ownerHash) = parseStdAddress(onBehalf);
            // C-M1: non-basechain onBehalf must never throw after receipt;
            // refund the actual basechain sender cleanly instead.
            if (onBehalfWc != myWc) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            val opKey = processedOpKey(ownerHash, userOpId);
            if (aux.processedOps.exists(opKey)) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            if (st.paused || st.haltedInsolvent || wantCol != isColWallet) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            val maxSupplyCap = readCap(aux, CAP_SUPPLY_KEY);
            val maxColCap = readCap(aux, CAP_COL_KEY);
            if (
                hasSunsetMode(st) ||
                (wantCol
                    ? (maxColCap > 0 && (ledgers.cTotal as int) + amount > maxColCap)
                    : (maxSupplyCap > 0 && (ledgers.sTotal as int) + amount > maxSupplyCap))
            ) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            accrueIrm(mutate ledgers, mutate dyn, cfg.params);
            val mintedShares = wantCol
                ? toSharesFloor(amount, ledgers.cTotal as int, extra.cShares as int)
                : toSharesFloor(amount, ledgers.sTotal as int, ledgers.sShares as int);
            if (mintedShares <= 0) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            if (esc.escrowIn.exists(opKey)) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            if (wantCol) {
                ledgers.cTotal = clampUint128((ledgers.cTotal as int) + amount);
                extra.cShares = clampUint128((extra.cShares as int) + mintedShares);
            } else {
                ledgers.sTotal = clampUint128((ledgers.sTotal as int) + amount);
                ledgers.sShares = clampUint128((ledgers.sShares as int) + mintedShares);
                // CB credit is applied on OP_CREDIT_ACK (not before credit succeeds)
            }
            aux.processedOps.set(opKey, 1);
            aux.processedCount = ((aux.processedCount as int) + 1) as uint32;
            esc.escrowIn.set(opKey, EscrowInEntry {
                isCol: wantCol,
                ownerHash: ownerHash,
                fromHash: fromHash,
                amount: amount as uint128,
                shares: mintedShares as uint128,
                opId: userOpId,
            }.toCell());
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);

            val creditBody = beginCell()
                .storeUint(wantCol ? OP_CREDIT_COL : OP_CREDIT_SUP, 32)
                .storeUint(userOpId, 64)
                .storeUint(mintedShares as uint128, 128)
                .storeUint(ownerHash, 256)
                .endCell();
            val creditMsg = createMessage({
                bounce: BounceMode.RichBounce,
                value: 0,
                dest: userPosAutoDeploy(
                    addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, ownerHash
                ),
                body: creditBody,
            });
            creditMsg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
            return;
        }

        // REPAY & LIQUIDATE: loan wallet only, WORK EVEN WHEN PAUSED OR CB-TRIPPED!
        if (subop == SUBOP_REPAY) {
            var targetAddr = fromAddr;
            if (fwd.remainingBitsCount() > 0) {
                if (fwd.remainingBitsCount() < 267) {
                    addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                    saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                    return;
                }
                val (tOk, tAddr) = tryLoadStdAddressSafe(mutate fwd);
                if (!tOk) {
                    addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                    saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                    return;
                }
                targetAddr = tAddr;
            }
            val (targetWc, targetHash) = parseStdAddress(targetAddr);
            if (targetWc != myWc) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            if (!isLoanWallet) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            val opKey = processedOpKey(targetHash, userOpId);
            if (aux.processedOps.exists(opKey)) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            accrueIrm(mutate ledgers, mutate dyn, cfg.params);
            if (esc.escrowLiq.exists(opKey)) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            aux.processedOps.set(opKey, 1);
            aux.processedCount = ((aux.processedCount as int) + 1) as uint32;
            esc.escrowLiq.set(opKey, EscrowLiqEntry {
                payerHash: fromHash,
                targetOwnerHash: targetHash,
                amount: amount as uint128,
                opId: userOpId,
                createdAt: blockchain.now() as uint32,
            });
            extra.accountedLExtra = clampUint128((extra.accountedLExtra as int) + amount);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);

            val repBody = beginCell()
                .storeUint(OP_REP_EXEC, 32)
                .storeUint(userOpId, 64)
                .storeUint(amount as uint128, 128)
                .storeUint(ledgers.bTotal, 128)
                .storeUint(ledgers.bShares, 128)
                .storeUint(targetHash, 256)
                .endCell();
            val repMsg = createMessage({
                bounce: BounceMode.RichBounce,
                value: 0,
                dest: calcUserPosAddress(
                    addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, targetHash
                ),
                body: repBody,
            });
            repMsg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
            return;
        }

        if (subop == SUBOP_LIQUIDATE) {
            // C-1: split wallet-side authentication from malformed-payload checks.
            // Collateral Jettons received by the col wallet must ALWAYS be refunded as C,
            // never merged into the loan-asset refundL ledger.
            if (!isLoanWallet) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            // R-8: enforce documented 0.15 TON liquidation notification floor;
            // underfunded liquidations refund safely instead of running out of gas after receipt.
            if ((in.valueCoins as int) < (MIN_OP_GAS_LIQ as int)) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            if (fwd.remainingBitsCount() < 267 || fwd.remainingRefsCount() < 1) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            val (tOk, targetAddr) = tryLoadStdAddressSafe(mutate fwd);
            if (!tOk) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            val (minOk, minSeize) = tryLoadCoinsSafe(mutate fwd);
            if (!minOk || fwd.remainingRefsCount() < 1) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            val dualProofCell = fwd.loadRef();
            val (targetWc, targetHash) = parseStdAddress(targetAddr);
            if (targetWc != myWc) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            val opKey = processedOpKey(targetHash, userOpId);
            if (aux.processedOps.exists(opKey)) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            accrueIrm(mutate ledgers, mutate dyn, cfg.params);
            val params = cfg.params.load();

            val (oOk, _, colLow, loanHigh, colRaw, loanRaw) = tryVerifyDualOracle(dualProofCell, dyn, params, true);
            var oracleOk = oOk;
            if (oracleOk && cfg.guards != null) {
                // Liquidations are risk-reducing: never blocked by price-jump CB;
                // a verified fresh oracle proof advances anchors and persists config.
                if (!applyPriceJumpGuards(mutate cfg, colRaw, loanRaw, false)) {
                    oracleOk = false;
                } else {
                    st.config = cfg.toCell();
                }
            }
            if (!oracleOk) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }

            if (esc.escrowLiq.exists(opKey)) {
                addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                return;
            }
            aux.processedOps.set(opKey, 1);
            aux.processedCount = ((aux.processedCount as int) + 1) as uint32;
            esc.escrowLiq.set(opKey, EscrowLiqEntry {
                payerHash: fromHash,
                targetOwnerHash: targetHash,
                amount: amount as uint128,
                opId: userOpId,
                createdAt: blockchain.now() as uint32,
            });
            extra.accountedLExtra = clampUint128((extra.accountedLExtra as int) + amount);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);

            val risk = params.risk.load();
            val cb = params.cb.load();
            val liqExtra = beginCell()
                .storeUint(risk.epsilonWad, 128)
                .storeUint(risk.phiLiqWad, 128)
                .storeUint(cb.dustLoanUnits, 128)
                .storeUint(risk.colDecimals, 8)
                .storeUint(risk.loanDecimals, 8)
                .endCell();
            val liqParams = beginCell()
                .storeUint(colLow as uint128, 128)
                .storeUint(loanHigh as uint128, 128)
                .storeUint(risk.lltvWad, 128)
                .storeUint(risk.hfTargetWad, 128)
                .storeUint(risk.hfCritWad, 128)
                .storeUint(risk.lifMinWad, 128)
                .storeUint(risk.lifMaxWad, 128)
                .storeRef(liqExtra)
                .endCell();
            val poolSnap = beginCell()
                .storeUint(ledgers.bTotal, 128)
                .storeUint(ledgers.bShares, 128)
                .storeUint(ledgers.cTotal, 128)
                .storeUint(extra.cShares, 128)
                .endCell();
            val liqBody = beginCell()
                .storeUint(OP_LIQ_EXEC, 32)
                .storeUint(userOpId, 64)
                .storeUint(amount as uint128, 128)
                .storeUint(minSeize as uint128, 128)
                .storeUint(targetHash, 256)
                .storeRef(liqParams)
                .storeRef(poolSnap)
                .endCell();
            val liqMsg = createMessage({
                bounce: BounceMode.RichBounce,
                value: 0,
                dest: calcUserPosAddress(
                    addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, targetHash
                ),
                body: liqBody,
            });
            liqMsg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
            return;
        }

        // Unknown subop => refund safely
        addRefund(mutate aux, mutate extra, isColWallet, fromHash, amount);
        saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
        return;
    }

    // --------------------------------------------------------
    // 7. UserPosition -> Pool 2PC handlers (strict deterministic sender check)
    // --------------------------------------------------------
    if (
        op == OP_CREDIT_ACK ||
        op == OP_WD_COL_REQ ||
        op == OP_WD_SUP_REQ ||
        op == OP_EMERGENCY_EXIT_REQ ||
        op == OP_BRW_REQ ||
        op == OP_BRW_RELEASE ||
        op == OP_BRW_ABORT ||
        op == OP_REP_SETTLE ||
        op == OP_LIQ_SETTLE
    ) {
        val ownerHash = body.loadUint(256) as uint256;
        val expectedPos = calcUserPosAddress(
            addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, ownerHash
        );
        assert(in.senderAddress == expectedPos) throw ERR_UNAUTHORIZED;

        var sGrp = st.state.load();
        var ledgers = sGrp.ledgers.load();
        var extra = sGrp.extraLedgers.load();
        var esc = st.escrows.load();
        var aux = st.aux.load();

        if (op == OP_CREDIT_ACK) {
            var dyn = sGrp.dynamic.load();
            val key = processedOpKey(ownerHash, opId);
            val found = esc.escrowIn.get(key);
            if (found.isFound) {
                val eIn = found.loadValue().load();
                assert(eIn.ownerHash == ownerHash && eIn.opId == opId) throw ERR_UNAUTHORIZED;
                val params = cfg.params.load();
                val cb = params.cb.load();
                if (eIn.isCol) {
                    checkAndUpdateCbCol(mutate dyn, ledgers, cb, 0, eIn.amount as int, false);
                } else {
                    checkAndUpdateCb(mutate dyn, ledgers, cb, 0, eIn.amount as int, false);
                }
                esc.escrowIn.delete(key);
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            }
            return;
        }

        if (op == OP_WD_COL_REQ || op == OP_WD_SUP_REQ || op == OP_EMERGENCY_EXIT_REQ) {
            var dyn = sGrp.dynamic.load();
            val params = cfg.params.load();
            validateIrmConfigLoaded(params);
            val isCol = body.loadBool();
            val shares = body.loadUint(128) as int;
            val freeColAfter = body.loadUint(128) as int;
            val debtShares = body.loadUint(128) as int;
            var det = body.loadRef().beginParse();
            val recipient = det.loadAddress();
            val minAssetsOut = det.loadUint(128) as int;
            val oracleProof = det.loadMaybeRef();
            val (recWc, recHash) = parseStdAddress(recipient);
            assert(recWc == myWc) throw ERR_UNAUTHORIZED;
            val opKey = processedOpKey(ownerHash, opId);

            accrueIrm(mutate ledgers, mutate dyn, cfg.params);

            // Reject conditions send OP_WD_NACK (clean rollback, NEVER touches debtShares)
            var reject = false;
            val sunset = hasSunsetMode(st);
            // Sunset / wind-down mode keeps withdrawals and emergency exits unconditionally open.
            if (st.paused && !sunset && op != OP_EMERGENCY_EXIT_REQ) { reject = true; }
            if (st.haltedInsolvent && !isCol) { reject = true; }
            if (aux.processedOps.exists(opKey) || shares <= 0) { reject = true; }

            var outAmt = 0;
            var colLow = 0;
            var loanHigh = 0;
            if (!reject) {
                if (isCol) {
                    if (shares > (extra.cShares as int)) {
                        reject = true;
                    } else {
                        outAmt = toAssetsFloor(shares, ledgers.cTotal as int, extra.cShares as int);
                        if (outAmt <= 0 || outAmt < minAssetsOut) { reject = true; }
                    }
                } else {
                    if (shares > (ledgers.sShares as int)) {
                        reject = true;
                    } else {
                        outAmt = toAssetsFloor(shares, ledgers.sTotal as int, ledgers.sShares as int);
                        val avail = (ledgers.sTotal as int) - (ledgers.bTotal as int);
                        if (outAmt <= 0 || outAmt < minAssetsOut || outAmt > avail) { reject = true; }
                    }
                }
            }

            // Hard per-tx withdraw cap (never blocks OP_EMERGENCY_EXIT_REQ).
            if (!reject && op != OP_EMERGENCY_EXIT_REQ && cfg.guards != null) {
                val g = cfg.guards!.load();
                val cap = g.maxSingleWithdraw as int;
                if (cap > 0 && outAmt > cap) { reject = true; }
            }

            if (!reject && isCol && (debtShares > 0 || oracleProof != null)) {
                if (oracleProof == null) {
                    reject = true;
                } else {
                    val (oOk, _, cLow, lHigh, colRaw, loanRaw) = tryVerifyDualOracle(oracleProof!, dyn, params, false);
                    var oracleOk = oOk;
                    if (oracleOk && cfg.guards != null) {
                        // Only normal collateral withdraw with active debt is risk-increasing.
                        val enforceJump = op == OP_WD_COL_REQ && debtShares > 0;
                        if (!applyPriceJumpGuards(mutate cfg, colRaw, loanRaw, enforceJump)) {
                            oracleOk = false;
                        } else {
                            st.config = cfg.toCell();
                        }
                    }
                    if (!oracleOk) {
                        reject = true;
                    } else {
                        colLow = cLow;
                        loanHigh = lHigh;
                        if (debtShares > 0) {
                            val (colDecimals, loanDecimals, lltvWad) = loadRiskCore(params);
                            val remColAmt = toAssetsFloor(freeColAfter, ledgers.cTotal as int, extra.cShares as int);
                            val debtAmt = toAssetsCeil(debtShares, ledgers.bTotal as int, ledgers.bShares as int);
                            val colValWad = valueInWad(remColAmt, colLow, colDecimals);
                            val debtValWad = valueInWad(debtAmt, loanHigh, loanDecimals);
                            val hf = computeHealthFactorWad(colValWad, debtValWad, lltvWad);
                            if (hf < WAD) { reject = true; }
                        }
                    }
                }
            }

            // EWMA Circuit Breaker check (independent L / C series, oracle-independent for C).
            // M-3: OP_EMERGENCY_EXIT_REQ skips the trip gate (checkTrip=false) but still
            // updates the EWMA cleanly; oracle/HF checks above are unchanged.
            if (!reject) {
                val cb = params.cb.load();
                val exitExempt = op == OP_EMERGENCY_EXIT_REQ;
                if (!isCol) {
                    if (!checkAndUpdateCb(mutate dyn, ledgers, cb, outAmt, 0, !exitExempt)) {
                        reject = true;
                    }
                } else {
                    if (!checkAndUpdateCbCol(mutate dyn, ledgers, cb, outAmt, 0, !exitExempt)) {
                        reject = true;
                    }
                }
            }

            if (reject) {
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                val nackMsg = createMessage({
                    bounce: BounceMode.NoBounce,
                    value: 0,
                    dest: expectedPos,
                    body: packWdNack(opId, isCol, shares as uint128),
                });
                nackMsg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
                return;
            }

            if (!esc.escrowOut.isEmpty()) {
                assert(!esc.escrowOut.exists(opKey)) throw ERR_DUPLICATE_OP;
            }
            if (isCol) {
                ledgers.cTotal = ((ledgers.cTotal as int) - outAmt) as uint128;
                extra.cShares = ((extra.cShares as int) - shares) as uint128;
                extra.accountedCExtra = ((extra.accountedCExtra as int) + outAmt) as uint128;
            } else {
                ledgers.sTotal = ((ledgers.sTotal as int) - outAmt) as uint128;
                ledgers.sShares = ((ledgers.sShares as int) - shares) as uint128;
                extra.accountedLExtra = ((extra.accountedLExtra as int) + outAmt) as uint128;
            }
            aux.processedOps.set(opKey, 1);
            aux.processedCount = ((aux.processedCount as int) + 1) as uint32;
            val tag = allocateTransferTag(mutate aux, extra, opKey, outAmt, in.createdLt);
            esc.escrowOut.set(opKey, EscrowOutEntry {
                isCol: isCol,
                recipientHash: recHash,
                amount: outAmt as uint128,
                shares: shares as uint128,
                kind: op == OP_EMERGENCY_EXIT_REQ ? OP_KIND_EXIT : (isCol ? OP_KIND_WD_COL : OP_KIND_WD_SUP),
                posCommitted: true,
                jwState: JW_STATE_SENT,
                createdAt: blockchain.now() as uint32,
                createdSkimSeq: extra.skimSeq,
                opId: opId,
            });
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);

            reservePreFunded(in.valueCoins);
            val jw = isCol ? jettons.colJettonWallet : jettons.loanJettonWallet;
            sendJettonTransfer(jw, tag, outAmt, recipient, JETTON_TRANSFER_GAS, SEND_MODE_REGULAR);
            val ackMsg = createMessage({
                bounce: BounceMode.NoBounce,
                value: 0,
                dest: expectedPos,
                body: packWdAck(opId, isCol, shares as uint128),
            });
            ackMsg.send(SEND_MODE_CARRY_ALL_BALANCE);
            return;
        }

        if (op == OP_BRW_REQ) {
            var dyn = sGrp.dynamic.load();
            val params = cfg.params.load();
            validateIrmConfigLoaded(params);
            val amount = body.loadUint(128) as int;
            val colShares = body.loadUint(128) as int;
            val debtShares = body.loadUint(128) as int;
            var det = body.loadRef().beginParse();
            val recipient = det.loadAddress();
            val maxDebtShares = det.loadUint(128) as uint128;
            val oracleProof = det.loadRef();
            val (recWc, recHash) = parseStdAddress(recipient);
            assert(recWc == myWc) throw ERR_UNAUTHORIZED;
            val opKey = processedOpKey(ownerHash, opId);

            accrueIrm(mutate ledgers, mutate dyn, cfg.params);

            var reject = st.paused || st.haltedInsolvent || hasSunsetMode(st) || aux.processedOps.exists(opKey) || amount <= 0;
            // Hard per-tx borrow cap (clean NACK; never blocks repay/liquidate/emergency exit).
            if (!reject && cfg.guards != null) {
                val g = cfg.guards!.load();
                val cap = g.maxSingleBorrow as int;
                if (cap > 0 && amount > cap) { reject = true; }
            }
            val avail = (ledgers.sTotal as int) - (ledgers.bTotal as int);
            if (!reject && amount > avail) { reject = true; }

            var colLow = 0;
            var loanHigh = 0;
            var debtSharesMinted = 0;
            if (!reject) {
                val (oOk, _, cLow, lHigh, colRaw, loanRaw) = tryVerifyDualOracle(oracleProof, dyn, params, false);
                var oracleOk = oOk;
                if (oracleOk && cfg.guards != null) {
                    if (!applyPriceJumpGuards(mutate cfg, colRaw, loanRaw, true)) {
                        oracleOk = false;
                    } else {
                        st.config = cfg.toCell();
                    }
                }
                if (!oracleOk) {
                    reject = true;
                } else {
                    colLow = cLow;
                    loanHigh = lHigh;
                    debtSharesMinted = toSharesCeil(amount, ledgers.bTotal as int, ledgers.bShares as int);
                    val (colDecimals, loanDecimals, lltvWad) = loadRiskCore(params);
                    val colAmt = toAssetsFloor(colShares, ledgers.cTotal as int, extra.cShares as int);
                    val newDebtAmt = toAssetsCeil(
                        debtShares + debtSharesMinted,
                        (ledgers.bTotal as int) + amount,
                        (ledgers.bShares as int) + debtSharesMinted
                    );
                    val colValWad = valueInWad(colAmt, colLow, colDecimals);
                    val debtValWad = valueInWad(newDebtAmt, loanHigh, loanDecimals);
                    val hf = computeHealthFactorWad(colValWad, debtValWad, lltvWad);
                    if (hf < WAD) { reject = true; }
                    if (maxDebtShares > 0 && debtSharesMinted > (maxDebtShares as int)) { reject = true; }
                }
            }

            if (!reject) {
                if (!checkAndUpdateCb(mutate dyn, ledgers, params.cb.load(), amount, 0, true)) {
                    reject = true;
                }
            }

            if (reject) {
                saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
                val nackMsg = createMessage({
                    bounce: BounceMode.NoBounce,
                    value: 0,
                    dest: expectedPos,
                    body: packSimpleOp(OP_BRW_NACK, opId),
                });
                nackMsg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
                return;
            }

            // Phase 1 reserve: increment B_total / B_shares and escrowOut with posCommitted = false
            if (!esc.escrowOut.isEmpty()) {
                assert(!esc.escrowOut.exists(opKey)) throw ERR_DUPLICATE_OP;
            }
            ledgers.bTotal = ((ledgers.bTotal as int) + amount) as uint128;
            ledgers.bShares = ((ledgers.bShares as int) + debtSharesMinted) as uint128;
            extra.accountedLExtra = ((extra.accountedLExtra as int) + amount) as uint128;
            aux.processedOps.set(opKey, 1);
            aux.processedCount = ((aux.processedCount as int) + 1) as uint32;
            esc.escrowOut.set(opKey, EscrowOutEntry {
                isCol: false,
                recipientHash: recHash,
                amount: amount as uint128,
                shares: debtSharesMinted as uint128,
                kind: OP_KIND_BRW,
                posCommitted: false,
                jwState: JW_STATE_PRE_JW,
                createdAt: blockchain.now() as uint32,
                createdSkimSeq: extra.skimSeq,
                opId: opId,
            });
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);

            val risk = params.risk.load();
            val snap = beginCell()
                .storeUint(colLow as uint128, 128)
                .storeUint(loanHigh as uint128, 128)
                .storeUint(risk.lltvWad, 128)
                .storeUint(risk.colDecimals, 8)
                .storeUint(risk.loanDecimals, 8)
                .storeUint(ledgers.bTotal, 128)
                .storeUint(ledgers.bShares, 128)
                .storeUint(ledgers.cTotal, 128)
                .storeUint(extra.cShares, 128)
                .endCell();
            val commitBody = beginCell()
                .storeUint(OP_BRW_COMMIT, 32)
                .storeUint(opId, 64)
                .storeUint(amount as uint128, 128)
                .storeUint(debtSharesMinted as uint128, 128)
                .storeUint(maxDebtShares, 128)
                .storeUint(ownerHash, 256)
                .storeRef(snap)
                .endCell();
            val commitMsg = createMessage({
                bounce: BounceMode.RichBounce,
                value: 0,
                dest: expectedPos,
                body: commitBody,
            });
            commitMsg.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
            return;
        }

        if (op == OP_BRW_RELEASE) {
            assert((in.valueCoins as int) >= (MIN_OP_GAS_REP as int)) throw ERR_INSUFFICIENT_GAS;
            var opKey: uint256 = 0;
            if (body.remainingBitsCount() >= 256) {
                opKey = body.loadUint(256);
            } else {
                opKey = processedOpKey(ownerHash, opId);
            }
            val lookup = esc.escrowOut.get(opKey);
            if (!lookup.isFound) {
                // Idempotent confirmation if already released and popped by excesses
                val ackOnly = createMessage({
                    bounce: BounceMode.NoBounce,
                    value: 0,
                    dest: expectedPos,
                    body: packSimpleOp(OP_BRW_RELEASE, opId),
                });
                ackOnly.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
                return;
            }
            var e = lookup.loadValue();
            if (e.posCommitted || e.kind != OP_KIND_BRW) {
                // Already released once — idempotent ack only, NEVER double-send Jettons!
                val ackOnly = createMessage({
                    bounce: BounceMode.NoBounce,
                    value: 0,
                    dest: expectedPos,
                    body: packSimpleOp(OP_BRW_RELEASE, opId),
                });
                ackOnly.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
                return;
            }
            e.posCommitted = true;
            e.jwState = JW_STATE_SENT;
            esc.escrowOut.set(opKey, e);
            val tag = allocateTransferTag(mutate aux, extra, opKey, e.amount as int, in.createdLt);
            saveEscrowsAndAux(mutate st, esc, aux);

            reservePreFunded(in.valueCoins);
            val recAddr = address.fromWorkchainAndHash(myWc, e.recipientHash);
            sendJettonTransfer(jettons.loanJettonWallet, tag, e.amount as int, recAddr, JETTON_TRANSFER_GAS, SEND_MODE_REGULAR);
            val confirmMsg = createMessage({
                bounce: BounceMode.NoBounce,
                value: 0,
                dest: expectedPos,
                body: packSimpleOp(OP_BRW_RELEASE, opId),
            });
            confirmMsg.send(SEND_MODE_CARRY_ALL_BALANCE);
            return;
        }

        if (op == OP_BRW_ABORT) {
            var dyn = sGrp.dynamic.load();
            val opKey = processedOpKey(ownerHash, opId);
            val lookup = esc.escrowOut.get(opKey);
            if (!lookup.isFound) { return; }
            val e = lookup.loadValue();
            if (e.posCommitted || e.kind != OP_KIND_BRW) { return; }
            if (
                (ledgers.bTotal as int) < (e.amount as int) ||
                (ledgers.bShares as int) < (e.shares as int) ||
                (extra.accountedLExtra as int) < (e.amount as int)
            ) {
                return;
            }
            esc.escrowOut.delete(opKey);
            ledgers.bTotal = ((ledgers.bTotal as int) - (e.amount as int)) as uint128;
            ledgers.bShares = ((ledgers.bShares as int) - (e.shares as int)) as uint128;
            if (ledgers.bShares == 0 && (ledgers.bTotal as int) > 0) {
                clearGhostBorrowDebt(mutate st, mutate ledgers);
            }
            extra.accountedLExtra = ((extra.accountedLExtra as int) - (e.amount as int)) as uint128;
            rollbackCbOutflow(mutate dyn, e.amount as int);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }

        if (op == OP_REP_SETTLE) {
            var dyn = sGrp.dynamic.load();
            var opKey: uint256 = 0;
            val dsb = body.loadUint(128) as int;
            val actualPay = body.loadUint(128) as int;
            val excess = body.loadUint(128) as int;
            if (body.remainingBitsCount() >= 256) {
                opKey = body.loadUint(256);
            } else {
                opKey = processedOpKey(ownerHash, opId);
            }
            val popped = esc.escrowLiq.deleteAndGetDeleted(opKey);
            assert(popped.isFound) throw ERR_DUPLICATE_OP;
            val liqEntry = popped.loadValue();
            assert(liqEntry.targetOwnerHash == ownerHash) throw ERR_UNAUTHORIZED;
            accrueIrm(mutate ledgers, mutate dyn, cfg.params);
            assert(actualPay <= (liqEntry.amount as int)) throw ERR_INVALID_PARAM;
            assert(excess <= (liqEntry.amount as int) - actualPay) throw ERR_INVALID_PARAM;
            assert((extra.accountedLExtra as int) >= (liqEntry.amount as int)) throw ERR_OVERFLOW_GUARD;
            assert(dsb <= (ledgers.bShares as int)) throw ERR_OVERFLOW_GUARD;

            extra.accountedLExtra = ((extra.accountedLExtra as int) - (liqEntry.amount as int)) as uint128;
            ledgers.bShares = ((ledgers.bShares as int) - dsb) as uint128;
            val bDrop = minInt(ledgers.bTotal as int, actualPay);
            ledgers.bTotal = ((ledgers.bTotal as int) - bDrop) as uint128;
            ledgers.rReserve = ((ledgers.rReserve as int) + (actualPay - bDrop)) as uint128;
            var remExcess = excess;
            if (ledgers.bShares == 0 && (ledgers.bTotal as int) > 0) {
                if (remExcess > 0) {
                    val extraCover = minInt(ledgers.bTotal as int, remExcess);
                    ledgers.bTotal = ((ledgers.bTotal as int) - extraCover) as uint128;
                    remExcess -= extraCover;
                }
                if ((ledgers.bTotal as int) > 0) {
                    clearGhostBorrowDebt(mutate st, mutate ledgers);
                }
            }
            addRefund(mutate aux, mutate extra, false, liqEntry.payerHash, remExcess);
            saveAllState(mutate st, ledgers, extra, dyn, esc, aux);
            return;
        }

        if (op == OP_LIQ_SETTLE) {
            var opKey: uint256 = 0;
            val dsb = body.loadUint(128) as int;
            val actualRepay = body.loadUint(128) as int;
            val seizeCs = body.loadUint(128) as int;
            val seizeAmt = body.loadUint(128) as int;
            val refundAmt = body.loadUint(128) as int;
            var exS = body.loadRef().beginParse();
            val badDebtShares = exS.loadUint(128) as int;
            val feeCol = exS.loadUint(128) as int;
            if (exS.remainingBitsCount() >= 256) {
                opKey = exS.loadUint(256);
            } else {
                opKey = processedOpKey(ownerHash, opId);
            }
            val popped = esc.escrowLiq.deleteAndGetDeleted(opKey);
            assert(popped.isFound) throw ERR_DUPLICATE_OP;
            val liqEntry = popped.loadValue();
            assert(liqEntry.targetOwnerHash == ownerHash) throw ERR_UNAUTHORIZED;
            // Lazy dynamic-cell load: skip full PoolDynamic deserialization when dt <= 0
            // (the common same-block settle path), while preserving accrual semantics.
            val dynCellBefore = sGrp.dynamic;
            val prevAccrualTs = dynCellBefore.beginParse().loadUint(32) as int;
            var dynCellAfter = dynCellBefore;
            if ((blockchain.now() as int) > prevAccrualTs) {
                var dynNow = dynCellBefore.load();
                accrueIrm(mutate ledgers, mutate dynNow, cfg.params);
                dynCellAfter = dynNow.toCell();
            }
            // Bound snapshot deltas against live ledgers (no silent saturating truncation)
            val liqAmt = liqEntry.amount as int;
            val bSharesNow = ledgers.bShares as int;
            val cSharesNow = extra.cShares as int;
            val cTotalNow = ledgers.cTotal as int;
            assert(actualRepay + refundAmt <= liqAmt) throw ERR_INVALID_PARAM;
            assert(dsb + badDebtShares <= bSharesNow) throw ERR_OVERFLOW_GUARD;
            assert(seizeCs <= cSharesNow) throw ERR_OVERFLOW_GUARD;
            assert(seizeAmt <= cTotalNow) throw ERR_OVERFLOW_GUARD;
            assert(feeCol <= seizeAmt) throw ERR_OVERFLOW_GUARD;
            val accountedLNow = extra.accountedLExtra as int;
            assert(accountedLNow >= liqAmt) throw ERR_OVERFLOW_GUARD;

            extra.accountedLExtra = (accountedLNow - liqAmt) as uint128;

            // Loan repayment accounting
            ledgers.bShares = (bSharesNow - dsb) as uint128;
            val bTotalNow = ledgers.bTotal as int;
            val bDrop = minInt(bTotalNow, actualRepay);
            ledgers.bTotal = (bTotalNow - bDrop) as uint128;
            ledgers.rReserve = ((ledgers.rReserve as int) + (actualRepay - bDrop)) as uint128;
            addRefund(mutate aux, mutate extra, false, liqEntry.payerHash, refundAmt);

            // 2-Tier Bad Debt Shield (Tier 1: R_reserve, Tier 2: isolated S_total; NEVER zero S_shares!)
            if (badDebtShares > 0) {
                val preSocializationSTotal = ledgers.sTotal as int;
                // If wiping the last borrower's shares, socialize 100% of remaining bTotal (no ghost debt)
                val d = badDebtShares >= (ledgers.bShares as int)
                    ? (ledgers.bTotal as int)
                    : minInt(
                        ledgers.bTotal as int,
                        toAssetsCeil(badDebtShares, ledgers.bTotal as int, ledgers.bShares as int)
                    );
                ledgers.bTotal = ((ledgers.bTotal as int) - d) as uint128;
                ledgers.bShares = ((ledgers.bShares as int) - badDebtShares) as uint128;
                val dR = minInt(d, ledgers.rReserve as int);
                ledgers.rReserve = ((ledgers.rReserve as int) - dR) as uint128;
                val dS = d - dR;
                if (dS > 0) {
                    val dSActual = minInt(dS, ledgers.sTotal as int);
                    ledgers.sTotal = ((ledgers.sTotal as int) - dSActual) as uint128;
                    ledgers.badDebtSocialized = ((ledgers.badDebtSocialized as int) + dSActual) as uint128;
                    if (ledgers.sTotal == 0) {
                        st.haltedInsolvent = true;
                    }
                    // R-5: Optional Bad-Debt Auto-Pause measured from resettable
                    // extra.badDebtPauseBaseline (updated on OP_POOL_SET_PAUSE(false)), so
                    // split liquidations accumulate identically and previously handled bad debt
                    // does not re-trip the pause after a guardian unpause.
                    if (dSActual > 0 && cfg.guards != null) {
                        val g = cfg.guards!.load();
                        val pauseBps = g.badDebtAutoPauseBps as int;
                        val badDebtDelta = (ledgers.badDebtSocialized as int) > (extra.badDebtPauseBaseline as int)
                            ? ((ledgers.badDebtSocialized as int) - (extra.badDebtPauseBaseline as int))
                            : 0;
                        if (
                            pauseBps > 0 &&
                            badDebtDelta * 10000 > (preSocializationSTotal + (badDebtDelta - dSActual)) * pauseBps
                        ) {
                            st.paused = true;
                        }
                    }
                }
            }
            if (ledgers.bShares == 0 && (ledgers.bTotal as int) > 0) {
                clearGhostBorrowDebt(mutate st, mutate ledgers);
            }

            // Collateral seize + protocol bonus cut -> Guardian pull-claimable refundC
            // assert(feeCol <= seizeAmt) above guarantees sendAmt >= 0.
            val sendAmt = seizeAmt - feeCol;
            val canDirectSend = (in.valueCoins as int) >= (LIQ_SETTLE_DIRECT_GAS as int);
            var seizeTag: uint64 = 0;
            if (seizeCs > 0 || seizeAmt > 0) {
                extra.cShares = ((extra.cShares as int) - seizeCs) as uint128;
                ledgers.cTotal = ((ledgers.cTotal as int) - seizeAmt) as uint128;
                if (feeCol > 0) {
                    val (_, guardianHash) = parseStdAddress(addrs.guardianAddr);
                    addRefund(mutate aux, mutate extra, true, guardianHash, feeCol);
                }
                if (sendAmt > 0) {
                    if (canDirectSend) {
                        if (!esc.escrowOut.isEmpty()) {
                            assert(!esc.escrowOut.exists(opKey)) throw ERR_DUPLICATE_OP;
                        }
                        seizeTag = allocateTransferTag(mutate aux, extra, opKey, sendAmt, in.createdLt);
                        extra.accountedCExtra = ((extra.accountedCExtra as int) + sendAmt) as uint128;
                        esc.escrowOut.set(opKey, EscrowOutEntry {
                            isCol: true,
                            recipientHash: liqEntry.payerHash,
                            amount: sendAmt as uint128,
                            shares: seizeCs as uint128,
                            kind: ESCROW_KIND_LIQ_SEIZE,
                            posCommitted: true,
                            jwState: JW_STATE_SENT,
                            createdAt: blockchain.now() as uint32,
                            createdSkimSeq: extra.skimSeq,
                            opId: opId,
                        });
                    } else {
                        // Insufficient gas for outbound seize transfer => safe pull-claimable refundC
                        addRefund(mutate aux, mutate extra, true, liqEntry.payerHash, sendAmt);
                    }
                }
            }
            saveAllStateWithDynCell(mutate st, ledgers, extra, dynCellAfter, esc, aux);

            if (sendAmt > 0 && canDirectSend) {
                val payerAddr = address.fromWorkchainAndHash(myWc, liqEntry.payerHash);
                sendJettonTransfer(jettons.colJettonWallet, seizeTag, sendAmt, payerAddr, 0, SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
            }
            return;
        }
    }

    if (op == OP_POOL_SET_CAPS) {
        assert(in.senderAddress == addrs.guardianAddr) throw ERR_UNAUTHORIZED;
        val newMaxSupplyCap = body.loadCoins();
        val newMaxColCap = body.loadCoins();
        val newSunsetMode = body.loadBool();
        body.assertEnd();
        // Sunset / wind-down mode is one-way and immutable once enabled.
        assert(!hasSunsetMode(st) || newSunsetMode) throw ERR_INVALID_PARAM;
        var aux = st.aux.load();
        writeCap(mutate aux, CAP_SUPPLY_KEY, newMaxSupplyCap as int);
        writeCap(mutate aux, CAP_COL_KEY, newMaxColCap as int);
        if (newSunsetMode) {
            st.marketId = ((st.marketId as int) | 0x8000) as uint16;
        }
        st.aux = aux.toCell();
        st.save();
        return;
    }

    if (op == OP_POOL_SET_SECURITY_GUARDS) {
        assert(in.senderAddress == addrs.guardianAddr) throw ERR_UNAUTHORIZED;
        val maxPriceJumpBps = body.loadUint(16) as uint16;
        val anchorColPriceWad = body.loadUint(128) as uint128;
        val anchorLoanPriceWad = body.loadUint(128) as uint128;
        val maxSingleBorrow = body.loadCoins();
        val maxSingleWithdraw = body.loadCoins();
        val badDebtAutoPauseBps = body.loadUint(16) as uint16;
        body.assertEnd();
        assert((maxPriceJumpBps as int) <= 5000) throw ERR_INVALID_PARAM;
        assert((badDebtAutoPauseBps as int) <= 10000) throw ERR_INVALID_PARAM;
        val guards = SecurityGuards {
            maxPriceJumpBps,
            anchorColPriceWad,
            anchorLoanPriceWad,
            maxSingleBorrow,
            maxSingleWithdraw,
            badDebtAutoPauseBps,
        };
        cfg.guards = guards.toCell();
        st.config = cfg.toCell();
        st.save();
        return;
    }

    throw 0xffff;
}

// ============================================================
// Get-Methods
// ============================================================

get fun getPoolState(): (uint16, bool, bool, uint128, uint128, uint128, uint128, uint128, uint128, uint128, uint128, uint128, uint128) {
    val st = PoolStorage.load();
    val sGrp = st.state.load();
    val l = sGrp.ledgers.load();
    val ex = sGrp.extraLedgers.load();
    return (
        (st.marketId & 0x7fff) as uint16,
        st.paused,
        st.haltedInsolvent,
        l.sTotal,
        l.sShares,
        l.bTotal,
        l.bShares,
        l.rReserve,
        l.badDebtSocialized,
        l.cTotal,
        ex.cShares,
        ex.accountedLExtra,
        ex.accountedCExtra
    );
}

get fun getRiskParams(): (uint8, uint8, uint16, uint16, uint128, uint128, uint128, uint128, uint128, uint128, uint128, uint128, uint32) {
    val st = PoolStorage.load();
    val params = loadPoolConfig(st.config).params.load();
    val r = params.risk.load();
    val cb = params.cb.load();
    return (
        r.colDecimals,
        r.loanDecimals,
        r.colFeedId,
        r.loanFeedId,
        r.lltvWad,
        r.hfTargetWad,
        r.hfCritWad,
        r.lifMinWad,
        r.lifMaxWad,
        r.epsilonWad,
        r.phiLiqWad,
        cb.dustLoanUnits,
        cb.tLockSec
    );
}

get fun getUserPositionAddress(ownerHash: uint256): address {
    val st = PoolStorage.load();
    val addrs = loadPoolConfig(st.config).addresses.load();
    return calcUserPosAddress(
        addrs.userPosCode, addrs.userPosEmptyBal, addrs.userPosEmptyAct, addrs.userPosEmptyPq, ownerHash
    );
}

get fun getEscrowCounts(): (int, int, int, int, int) {
    val st = PoolStorage.load();
    val esc = st.escrows.load();
    val aux = st.aux.load();
    return (
        countMapEntries(esc.escrowIn),
        countMapEntries(esc.escrowOut),
        countMapEntries(esc.escrowLiq),
        countMapEntries(esc.quarantine),
        aux.processedCount as int
    );
}

get fun getRefundBalances(ownerHash: uint256): (uint128, uint128) {
    if (ownerHash == CAP_SUPPLY_KEY || ownerHash == CAP_COL_KEY) {
        return (0, 0);
    }
    val st = PoolStorage.load();
    val aux = st.aux.load();
    val rl = aux.refundL.get(ownerHash);
    val rc = aux.refundC.get(ownerHash);
    return (
        rl.isFound ? rl.loadValue() : 0,
        rc.isFound ? rc.loadValue() : 0
    );
}

// Additive non-breaking getter alias with int-typed ownerHash/return values.
get fun getPendingRefund(ownerHash: int): (int, int) {
    val key = (ownerHash & 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) as uint256;
    if (key == CAP_SUPPLY_KEY || key == CAP_COL_KEY) {
        return (0, 0);
    }
    val st = PoolStorage.load();
    val aux = st.aux.load();
    val rl = aux.refundL.get(key);
    val rc = aux.refundC.get(key);
    return (
        rl.isFound ? (rl.loadValue() as int) : 0,
        rc.isFound ? (rc.loadValue() as int) : 0
    );
}

get fun getOracleState(): (uint64, uint32, uint256) {
    val st = PoolStorage.load();
    val dyn = st.state.load().dynamic.load();
    return (dyn.epochId, dyn.epochTs, dyn.epochPriceRoot);
}

get fun getIrmState(): (uint32, uint128, uint128, uint128) {
    val st = PoolStorage.load();
    val sGrp = st.state.load();
    val l = sGrp.ledgers.load();
    val dyn = sGrp.dynamic.load();
    val irm1 = loadPoolConfig(st.config).params.load().irm1.load();
    val util = computeUtilizationWad(l.bTotal as int, l.sTotal as int) as uint128;
    return (dyn.lastAccrualTs, dyn.rStarWad, irm1.reserveFactorWad, util);
}

get fun getCircuitBreakerState(): (uint128, uint128, uint32, uint128, uint32, uint128) {
    val st = PoolStorage.load();
    val dyn = st.state.load().dynamic.load();
    val cb = loadPoolConfig(st.config).params.load().cb.load();
    return (
        dyn.outflowEwma,
        dyn.tvlRefEma,
        dyn.lastCbTs,
        cb.cbGammaWad,
        cb.cbWindowSec,
        cb.cbBetaInWad
    );
}

get fun getCollateralCircuitBreakerState(): (uint128, uint128, uint32) {
    val st = PoolStorage.load();
    val colDyn = st.state.load().dynamic.load().colCb.load();
    return (colDyn.outflowEwmaCol, colDyn.tvlRefEmaCol, colDyn.lastCbTsCol);
}

get fun getQuarantineEntry(opId: uint64): (bool, bool, uint256, uint256, uint128, uint128, uint128, uint8, bool, uint8, uint32) {
    val st = PoolStorage.load();
    val esc = st.escrows.load();
    var cur = esc.quarantine.findFirst();
    var found = false;
    var q = QuarantineEntry {
        isCol: false,
        ownerHash: 0,
        recipientHash: 0,
        amount: 0,
        shares: 0,
        debtShares: 0,
        kind: 0,
        posCommitted: false,
        jwState: 0,
        createdAt: 0,
        opId: 0,
    };
    while (cur.isFound && !found) {
        val cand = cur.loadValue().load();
        if (cand.opId == opId) {
            q = cand;
            found = true;
        }
        cur = esc.quarantine.iterateNext(cur);
    }
    if (!found) {
        return (false, false, 0, 0, 0, 0, 0, 0, false, 0, 0);
    }
    return (
        true,
        q.isCol,
        q.ownerHash,
        q.recipientHash,
        q.amount,
        q.shares,
        q.debtShares,
        q.kind,
        q.posCommitted,
        q.jwState,
        q.createdAt
    );
}

get fun getQuarantineEntryScoped(ownerHash: uint256, opId: uint64): (bool, bool, uint256, uint256, uint128, uint128, uint128, uint8, bool, uint8, uint32) {
    val st = PoolStorage.load();
    val esc = st.escrows.load();
    val res = esc.quarantine.get(processedOpKey(ownerHash, opId));
    if (!res.isFound) {
        return (false, false, 0, 0, 0, 0, 0, 0, false, 0, 0);
    }
    val q = res.loadValue().load();
    return (
        true,
        q.isCol,
        q.ownerHash,
        q.recipientHash,
        q.amount,
        q.shares,
        q.debtShares,
        q.kind,
        q.posCommitted,
        q.jwState,
        q.createdAt
    );
}

get fun getRecentSettledEntry(tag: uint64): (bool, bool, uint256, uint128, uint32) {
    val st = PoolStorage.load();
    val extra = st.state.load().extraLedgers.load();
    val res = extra.recentSettled.get(tag);
    if (!res.isFound) {
        return (false, false, 0, 0, 0);
    }
    val rs = res.loadValue();
    return (true, rs.isCol, rs.ownerHash, rs.amount, rs.settledAt);
}

get fun getRecentSettledCount(): int {
    val st = PoolStorage.load();
    val extra = st.state.load().extraLedgers.load();
    return countMapEntries(extra.recentSettled);
}

get fun getSettledArchiveEntry(tag: uint64): (bool, bool, uint256, uint128, uint32, uint32) {
    val st = PoolStorage.load();
    val extra = st.state.load().extraLedgers.load();
    val res = extra.settledArchive.get(tag);
    if (!res.isFound) {
        return (false, false, 0, 0, 0, 0);
    }
    val ae = res.loadValue();
    return (true, ae.isCol, ae.ownerHash, ae.amount, ae.settledAt, ae.createdSkimSeq);
}

get fun getSettledArchiveCount(): int {
    val st = PoolStorage.load();
    val extra = st.state.load().extraLedgers.load();
    return countMapEntries(extra.settledArchive);
}

get fun getSkimSeq(): uint32 {
    val st = PoolStorage.load();
    return st.state.load().extraLedgers.load().skimSeq;
}

get fun getBadDebtPauseBaseline(): uint128 {
    val st = PoolStorage.load();
    return st.state.load().extraLedgers.load().badDebtPauseBaseline;
}

get fun getJettonWallets(): (address, address, bool) {
    val st = PoolStorage.load();
    val j = loadPoolConfig(st.config).jettons.load();
    return (j.loanJettonWallet, j.colJettonWallet, j.walletsLocked);
}

get fun getCapState(): (int, int, bool) {
    val st = PoolStorage.load();
    val aux = st.aux.load();
    val sunset = (((st.marketId as int) & 0x8000) != 0);
    return (readCap(aux, CAP_SUPPLY_KEY), readCap(aux, CAP_COL_KEY), sunset);
}

get fun getJettonLayouts(): (int, int) {
    val st = PoolStorage.load();
    val j = loadPoolConfig(st.config).jettons.load();
    val deriv = j.derivation.load();
    return (derivLayout(deriv.loanLayout) as int, derivLayout(deriv.colLayout) as int);
}

get fun getSecurityGuards(): (int, int, int, int, int, int) {
    val st = PoolStorage.load();
    val cfg = loadPoolConfig(st.config);
    if (cfg.guards == null) {
        return (0, 0, 0, 0, 0, 0);
    }
    val g = cfg.guards!.load();
    return (
        g.maxPriceJumpBps as int,
        g.anchorColPriceWad as int,
        g.anchorLoanPriceWad as int,
        g.maxSingleBorrow as int,
        g.maxSingleWithdraw as int,
        g.badDebtAutoPauseBps as int
    );
}

get fun getWithdrawableReserve(): (int, int) {
    val st = PoolStorage.load();
    val sGrp = st.state.load();
    val l = sGrp.ledgers.load();
    val extra = sGrp.extraLedgers.load();
    val (withdrawable, minCushion) = calcReserveCushion(
        l.rReserve as int,
        l.bTotal as int,
        extra.reserveWithdrawnCumulative as int
    );
    val cashAvail = maxInt(0, (l.sTotal as int) + (l.rReserve as int) - (l.bTotal as int));
    return (minInt(withdrawable, cashAvail), minCushion);
}
