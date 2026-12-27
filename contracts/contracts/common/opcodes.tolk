tolk 1.5

// ============================================================
// Aegis TON-PQ: Canonical Opcodes, Domain Tags & Error Codes
// Every protocol message starts with 96-bit header: (op: uint32, op_id: uint64)
// ============================================================

// Standard TEP-74 Jetton
const OP_JETTON_TRANSFER: uint32              = 0x0f8a7ea5;
const OP_JETTON_INTERNAL_TRANSFER: uint32     = 0x178d4519;
const OP_JETTON_TRANSFER_NOTIFICATION: uint32 = 0x7362d09c;
const OP_JETTON_EXCESSES: uint32              = 0xd53276db;

// forward_payload sub-opcodes inside OP_JETTON_TRANSFER_NOTIFICATION
const SUBOP_SUPPLY: uint8      = 0x01;
const SUBOP_DEPOSIT_COL: uint8 = 0x02;
const SUBOP_REPAY: uint8       = 0x03;
const SUBOP_LIQUIDATE: uint8   = 0x04;

// User -> UserPosition (Internal messages only)
const OP_POS_INIT: uint32           = 0xae100001;
const OP_POS_WITHDRAW_COL: uint32   = 0xae100010;
const OP_POS_WITHDRAW_SUP: uint32   = 0xae100011;
const OP_POS_BORROW: uint32         = 0xae100012;
const OP_POS_ROTATE_ROOT: uint32    = 0xae100013;
const OP_POS_EMERGENCY_EXIT: uint32 = 0xae100014;
const OP_POS_RETRY_RELEASE: uint32  = 0xae100015;
const OP_POS_RECOVER_LOCK: uint32   = 0xae100016;

// Pool <-> UserPosition (2PC internal messages)
const OP_CREDIT_SUP: uint32          = 0xae200001;
const OP_CREDIT_COL: uint32          = 0xae200002;
const OP_CREDIT_ACK: uint32          = 0xae200003;
const OP_WD_COL_REQ: uint32          = 0xae200010;
const OP_WD_SUP_REQ: uint32          = 0xae200011;
const OP_WD_ACK: uint32              = 0xae200012;
const OP_WD_NACK: uint32             = 0xae200013;
const OP_BRW_REQ: uint32             = 0xae200020;
const OP_BRW_COMMIT: uint32          = 0xae200021;
const OP_BRW_NACK: uint32            = 0xae200022;
const OP_BRW_RELEASE: uint32         = 0xae200023;
const OP_BRW_ABORT: uint32           = 0xae200024;
const OP_REP_EXEC: uint32            = 0xae200030;
const OP_LIQ_EXEC: uint32            = 0xae200040;
const OP_LIQ_SETTLE: uint32          = 0xae200041;
const OP_REP_SETTLE: uint32          = 0xae200042;
const OP_LOCK_EXPIRED_NOTIFY: uint32 = 0xae200050;
const OP_EMERGENCY_EXIT_REQ: uint32  = 0xae200060;

// Pool User / Governance actions
const OP_POOL_CLAIM_REFUND: uint32         = 0xae300001;
const OP_POOL_RECONCILE_QUARANTINE: uint32 = 0xae300002;
const OP_POOL_SKIM_EXCESS: uint32          = 0xae300003;
const OP_POOL_SET_PAUSE: uint32            = 0xae300004;
const OP_POOL_UPDATE_PARAMS: uint32        = 0xae300005;
const OP_POOL_UPDATE_ORACLE_ROOT: uint32   = 0xae300006;
const OP_POOL_SET_JETTON_WALLETS: uint32   = 0xae300007;
const OP_POOL_SET_CAPS: uint32             = 0xae300008;
const OP_POOL_SET_SECURITY_GUARDS: uint32  = 0xae300009;
const OP_POOL_RECOVER_SILENT_BOUNCE: uint32 = 0xae30000a;
const OP_POOL_WITHDRAW_RESERVE: uint32       = 0xae30000b;

// ProtocolRegistry (immutable V1 -> V2 upgrade/migration registry)
const OP_REG_REGISTER_MARKET: uint32   = 0xae610801;
const OP_REG_PROPOSE_UPGRADE: uint32   = 0xae610802;
const OP_REG_SET_STATUS: uint32        = 0xae610803;
const OP_REG_SET_CORE_ADDRESSES: uint32 = 0xae610804;

// wTON 1:1 TEP-74 Wrapper (native TON <-> wTON)
const OP_WTON_WRAP: uint32                 = 0xae600001;
const OP_JETTON_BURN: uint32               = 0x595f07bc;
const OP_JETTON_BURN_NOTIFICATION: uint32  = 0x7bdd97de;

// OracleEpochVerifier
const OP_ORACLE_UPDATE_EPOCH: uint32  = 0xae400001;
const OP_ORACLE_ROTATE_SIGNER: uint32 = 0xae400002;

// GuardianTimelock
const OP_GOV_PAUSE_NOW: uint32       = 0xae500001;
const OP_GOV_UNPAUSE: uint32         = 0xae500002;
const OP_GOV_QUEUE: uint32           = 0xae500003;
const OP_GOV_EXECUTE: uint32         = 0xae500004;
const OP_GOV_CANCEL: uint32          = 0xae500005;
const OP_GOV_REGISTER_MARKET: uint32 = 0xae500006;
const OP_GOV_ROTATE_GUARDIAN: uint32 = 0xae500007;

// Domain separation constants (8-byte ASCII big-endian uint64)
const DOM_MSG: uint64    = 0x41454749534d5347; // "AEGISMSG"
const DOM_DIGEST: uint64 = 0x4145474953444947; // "AEGISDIG"
const DOM_CHAIN: uint64  = 0x414547495343484e; // "AEGISCHN"
const DOM_CHUNK: uint64  = 0x414547495343484b; // "AEGISCHK"
const DOM_LEAF: uint64   = 0x41454749534c4541; // "AEGISLEA"
const DOM_NODE: uint64   = 0x41454749534e4f44; // "AEGISNOD"
const DOM_ORACLE: uint64 = 0x41454749534f5243; // "AEGISORC"

// Error codes
const ERR_UNAUTHORIZED: int           = 100;
const ERR_ALREADY_INITIALIZED: int    = 101;
const ERR_EXPIRED: int                = 102;
const ERR_PQ_SUM_INVALID: int         = 103;
const ERR_PQ_ROOT_MISMATCH: int       = 104;
const ERR_PQ_LEAF_REUSED: int         = 105;
const ERR_PQ_QUORUM_INSUFFICIENT: int = 106;
const ERR_EXTERNAL_FORBIDDEN: int     = 107;

const ERR_PAUSED: int                 = 200;
const ERR_POSITION_LOCKED: int        = 201;
const ERR_INSUFFICIENT_SHARES: int    = 202;
const ERR_INSUFFICIENT_LIQUIDITY: int = 203;
const ERR_INSUFFICIENT_HF: int        = 204;
const ERR_CIRCUIT_BREAKER: int        = 205;
const ERR_INSUFFICIENT_GAS: int       = 206;
const ERR_DUPLICATE_OP: int           = 207;
const ERR_QUARANTINE_NOT_EMPTY: int   = 208;
const ERR_LOCK_NOT_EXPIRED: int       = 209;

const ERR_ORACLE_STALE: int         = 300;
const ERR_ORACLE_SPREAD_HIGH: int   = 301;
const ERR_ORACLE_PROOF_INVALID: int = 302;
const ERR_ORACLE_EPOCH_OLD: int     = 303;

const ERR_TIMELOCK_NOT_READY: int = 400;
const ERR_INVALID_PARAM: int      = 401;
const ERR_EXECUTION_PENDING: int  = 402;

const ERR_ZERO_AMOUNT: int    = 500;
const ERR_OVERFLOW_GUARD: int = 501;

// Active op kinds on UserPosition
const OP_KIND_NONE: uint8    = 0;
const OP_KIND_WD_COL: uint8  = 1;
const OP_KIND_WD_SUP: uint8  = 2;
const OP_KIND_BRW: uint8     = 3;
const OP_KIND_EXIT: uint8    = 4;

// Minimum TON storage reserve on basechain contracts (0.05 TON)
const MIN_STORAGE_RESERVE: coins = 50000000;
// Basechain gas fee forwarding defaults
const JETTON_TRANSFER_GAS: coins = 80000000; // 0.08 TON for PoolJW -> UserJW + excesses
const MIN_OP_GAS_USER: coins     = 220000000; // 0.22 TON covers WOTS+C-256 + 2PC + Jetton + excesses
const MIN_OP_GAS_SUPPLY: coins   = 100000000; // 0.10 TON forwarded with transfer_notification
const MIN_OP_GAS_LIQ: coins      = 150000000; // 0.15 TON covers liq exec + settle + seize jetton transfer
const MIN_OP_GAS_REP: coins      = 100000000; // 0.10 TON
const MIN_OP_GAS_CONFIRM: coins  = 55000000;  // 0.055 TON lightweight 2PC ack/confirm min (>0.05 malformed probe)
const MIN_OP_GAS_RETRY: coins    = 160000000; // 0.16 TON documented minimum for OP_POS_RETRY_RELEASE

// Calibrated WOTS+C-256 anti-griefing floors.
// Mainnet H=12 verification costs ~127k gas (~0.051 TON at 400 nanoton/gas);
// 2-of-3 quorum ~267k gas (~0.107 TON) plus outbound message value.
// These floors reject zero/dust malformed WOTS spam BEFORE storage loading or
// signature verification while staying safely below all legitimate funded calls
// (tests fund oracle updates at >=0.6 TON, governance quorum at >=0.5 TON,
// permissionless execute at >=0.15 TON, and user PQ actions at >=0.22 TON).
const MIN_OP_GAS_ORACLE_BASE: coins = 60000000;  // 0.06 TON base (pre-WOTS checks/dispatch)
const MIN_OP_GAS_GOV_BASE: coins    = 80000000;  // 0.08 TON base (governance dispatch)
const MIN_OP_GAS_WOTS_PER_SIG: coins = 60000000; // 0.06 TON per verified WOTS+C-256 leaf

// Calibrated per-contract ingress floors (checked BEFORE Storage.load()/dispatch).
// Empty-body plain TON top-ups remain free. These reject 1-nano/dust spam before
// any storage cell parsing while staying below every legitimate funded call.
const MIN_OP_GAS_ORACLE_ADMIN: coins       = 50000000;  // 0.05 TON oracle signer admin
const MIN_OP_GAS_REGISTRY: coins           = 50000000;  // 0.05 TON registry mutations
const MIN_OP_GAS_LOCK_NOTIFY: coins        = 40000000;  // 0.04 TON OP_LOCK_EXPIRED_NOTIFY
const MIN_OP_GAS_CLAIM: coins              = 120000000; // 0.12 TON OP_POOL_CLAIM_REFUND (JETTON_TRANSFER_GAS + 0.04 TON margin)
const MIN_OP_GAS_POOL_ADMIN: coins         = 40000000;  // 0.04 TON pool admin/governance ops
const MIN_OP_GAS_ADMIN: coins              = MIN_OP_GAS_POOL_ADMIN; // alias for admin/reserve-withdraw ingress floor
const MIN_OP_GAS_POOL_ORACLE: coins        = 20000000;  // 0.02 TON oracle root push (25m from OracleEpoch)
const MIN_OP_GAS_POOL_2PC: coins           = 5000000;   // 0.005 TON pool 2PC callbacks
const MIN_OP_GAS_POS_INIT: coins           = 50000000;  // 0.05 TON OP_POS_INIT (tests fund 80m+)
const MIN_OP_GAS_POS_2PC: coins            = 5000000;   // 0.005 TON position 2PC callbacks
const MIN_OP_GAS_WTON_WRAP: coins          = 50000000;  // 0.05 TON wTON wrap gas reserve
const MIN_OP_GAS_WTON_BURN_NOTIFY: coins   = 1000000;   // 0.001 TON wTON burn notification
const MIN_OP_GAS_WTON_WALLET: coins        = 10000000;  // 0.01 TON wTON wallet transfer/burn
const MIN_OP_GAS_WTON_INTERNAL: coins      = 20000000;  // 0.02 TON wTON internal_transfer
const MIN_OP_GAS_BOUNCE: coins             = 2000000;   // 0.002 TON bounce ingress floor (blocks 1-nano/1m dust)
const MIN_OP_GAS_EXCESSES: coins           = 2000000;   // 0.002 TON OP_JETTON_EXCESSES ingress floor

// Helper: parse 96-bit canonical message prefix (op, op_id)
@inline
fun parseHeader(mutate s: slice): (uint32, uint64) {
    val op = s.loadUint(32);
    val opId = s.loadUint(64);
    return (op, opId);
}

// Helper: extract address hash (uint256) and workchain (int8) from addr_std
@inline
fun parseStdAddress(a: address): (int8, uint256) {
    var s = a as slice;
    val tag = s.loadUint(3); // b{100} = addr_std, no anycast
    assert(tag == 4) throw ERR_UNAUTHORIZED;
    val wc = s.loadInt(8);
    val h = s.loadUint(256);
    return (wc, h);
}

@inline
fun addressHash(a: address): uint256 {
    val (_, h) = parseStdAddress(a);
    return h;
}
