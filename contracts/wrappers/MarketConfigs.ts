export const WAD = 1_000_000_000_000_000_000n; // 10^18
export const RAY = 1_000_000_000_000_000_000_000_000_000n; // 10^27
export const SECONDS_PER_YEAR = 31_557_600n; // 365.25 * 86400
export const VIRTUAL_SHARES = 1_000_000n;
export const VIRTUAL_ASSETS = 1n;

export const Opcodes = {
  // TEP-74 Jetton
  JETTON_TRANSFER: 0x0f8a7ea5,
  JETTON_INTERNAL_TRANSFER: 0x178d4519,
  JETTON_TRANSFER_NOTIFICATION: 0x7362d09c,
  JETTON_EXCESSES: 0xd53276db,

  // User -> UserPosition
  POS_INIT: 0xae100001,
  POS_WITHDRAW_COL: 0xae100010,
  POS_WITHDRAW_SUP: 0xae100011,
  POS_BORROW: 0xae100012,
  POS_ROTATE_ROOT: 0xae100013,
  POS_EMERGENCY_EXIT: 0xae100014,
  POS_RETRY_RELEASE: 0xae100015,
  POS_RECOVER_LOCK: 0xae100016,

  // Pool <-> UserPosition
  CREDIT_SUP: 0xae200001,
  CREDIT_COL: 0xae200002,
  CREDIT_ACK: 0xae200003,
  WD_COL_REQ: 0xae200010,
  WD_SUP_REQ: 0xae200011,
  WD_ACK: 0xae200012,
  WD_NACK: 0xae200013,
  BRW_REQ: 0xae200020,
  BRW_COMMIT: 0xae200021,
  BRW_NACK: 0xae200022,
  BRW_RELEASE: 0xae200023,
  BRW_ABORT: 0xae200024,
  REP_EXEC: 0xae200030,
  LIQ_EXEC: 0xae200040,
  LIQ_SETTLE: 0xae200041,
  REP_SETTLE: 0xae200042,
  LOCK_EXPIRED_NOTIFY: 0xae200050,
  EMERGENCY_EXIT_REQ: 0xae200060,

  // Pool Management
  POOL_CLAIM_REFUND: 0xae300001,
  POOL_RECONCILE_QUARANTINE: 0xae300002,
  POOL_SKIM_EXCESS: 0xae300003,
  POOL_SET_PAUSE: 0xae300004,
  POOL_UPDATE_PARAMS: 0xae300005,
  POOL_UPDATE_ORACLE_ROOT: 0xae300006,
  POOL_SET_JETTON_WALLETS: 0xae300007,
  POOL_SET_CAPS: 0xae300008,
  POOL_SET_SECURITY_GUARDS: 0xae300009,
  POOL_RECOVER_SILENT_BOUNCE: 0xae30000a,
  POOL_WITHDRAW_RESERVE: 0xae30000b,

  // ProtocolRegistry
  REG_REGISTER_MARKET: 0xae610801,
  REG_PROPOSE_UPGRADE: 0xae610802,
  REG_SET_STATUS: 0xae610803,
  REG_SET_CORE_ADDRESSES: 0xae610804,

  // TEP-74 additional standard opcodes
  JETTON_BURN: 0x595f07bc,
  JETTON_BURN_NOTIFICATION: 0x7bdd97de,

  // wTON 1:1 Wrapper
  WTON_WRAP: 0xae600001,

  // OracleEpochVerifier
  ORACLE_UPDATE_EPOCH: 0xae400001,
  ORACLE_ROTATE_SIGNER: 0xae400002,

  // GuardianTimelock
  GOV_PAUSE_NOW: 0xae500001,
  GOV_UNPAUSE: 0xae500002,
  GOV_QUEUE: 0xae500003,
  GOV_EXECUTE: 0xae500004,
  GOV_CANCEL: 0xae500005,
  GOV_REGISTER_MARKET: 0xae500006,
  GOV_ROTATE_GUARDIAN: 0xae500007,
} as const;

export const SubOps = {
  SUPPLY: 0x01,
  DEPOSIT_COL: 0x02,
  REPAY: 0x03,
  LIQUIDATE: 0x04,
} as const;

export const ErrorCodes = {
  ERR_UNAUTHORIZED: 100,
  ERR_ALREADY_INITIALIZED: 101,
  ERR_EXPIRED: 102,
  ERR_PQ_SUM_INVALID: 103,
  ERR_PQ_ROOT_MISMATCH: 104,
  ERR_PQ_LEAF_REUSED: 105,
  ERR_PQ_QUORUM_INSUFFICIENT: 106,
  ERR_EXTERNAL_FORBIDDEN: 107,
  ERR_PAUSED: 200,
  ERR_POSITION_LOCKED: 201,
  ERR_INSUFFICIENT_SHARES: 202,
  ERR_INSUFFICIENT_LIQUIDITY: 203,
  ERR_INSUFFICIENT_HF: 204,
  ERR_CIRCUIT_BREAKER: 205,
  ERR_INSUFFICIENT_GAS: 206,
  ERR_DUPLICATE_OP: 207,
  ERR_QUARANTINE_NOT_EMPTY: 208,
  ERR_LOCK_NOT_EXPIRED: 209,
  ERR_ORACLE_STALE: 300,
  ERR_ORACLE_SPREAD_HIGH: 301,
  ERR_ORACLE_PROOF_INVALID: 302,
  ERR_ORACLE_EPOCH_OLD: 303,
  ERR_TIMELOCK_NOT_READY: 400,
  ERR_INVALID_PARAM: 401,
  ERR_EXECUTION_PENDING: 402,
  ERR_ZERO_AMOUNT: 500,
  ERR_OVERFLOW_GUARD: 501,
} as const;

export interface MarketConfig {
  marketId: number;
  name: string;
  colSymbol: string;
  loanSymbol: string;
  colDecimals: number;
  loanDecimals: number;
  colFeedId: number;
  loanFeedId: number;
  lltvWad: bigint;
  hfTargetWad: bigint;
  hfCritWad: bigint;
  lifMinWad: bigint;
  lifMaxWad: bigint;
  epsilonWad: bigint;
  phiLiqWad: bigint;
  reserveFactorWad: bigint;
  uStarWad: bigint;
  kDWad: bigint;
  kUWad: bigint;
  kPWad: bigint;
  dzMaxWad: bigint;
  rStarMinWad: bigint;
  rStarMaxWad: bigint;
  rMinWad: bigint;
  rMaxWad: bigint;
  alphaBwWad: bigint;
  alphaLiqWad: bigint;
  gammaOracleWad: bigint; // per-second
  tMaxBw: number;
  tMaxLiq: number;
  deltaMaxLiqWad: bigint;
  cbGammaWad: bigint;
  cbWindowSec: number;
  cbBetaInWad: bigint;
  tLockSec: number;
  dustLoanUnits: bigint;
}

export const MARKET_TON_USDT: MarketConfig = {
  marketId: 0,
  name: 'TON / USDT',
  colSymbol: 'TON',
  loanSymbol: 'USDT',
  colDecimals: 9,
  loanDecimals: 6,
  colFeedId: 0,
  loanFeedId: 1,
  lltvWad: 770_000_000_000_000_000n,
  hfTargetWad: 1_050_000_000_000_000_000n,
  hfCritWad: 940_000_000_000_000_000n,
  lifMinWad: 1_030_000_000_000_000_000n,
  lifMaxWad: 1_100_000_000_000_000_000n,
  epsilonWad: 20_000_000_000_000_000n,
  phiLiqWad: 100_000_000_000_000_000n,
  reserveFactorWad: 100_000_000_000_000_000n,
  uStarWad: 850_000_000_000_000_000n,
  kDWad: 4_000_000_000_000_000_000n,
  kUWad: 6_000_000_000_000_000_000n,
  kPWad: 35_000_000_000_000_000_000n,
  dzMaxWad: 350_000_000_000_000_000n,
  rStarMinWad: 5_000_000_000_000_000n,
  rStarMaxWad: 800_000_000_000_000_000n,
  rMinWad: 1_000_000_000_000_000n,
  rMaxWad: 3_000_000_000_000_000_000n,
  alphaBwWad: 2_000_000_000_000_000_000n,
  alphaLiqWad: 1_000_000_000_000_000_000n,
  // R-6: 0.00025 WAD/s sigma growth. At age = tMaxLiq - 1 = 119s the multiplier is
  // exp(0.02975) ~= 1.0302, so realistic sigma0=0.01 WAD stays inside deltaMaxLiqWad.
  gammaOracleWad: 250_000_000_000_000n,
  tMaxBw: 60,
  tMaxLiq: 120,
  deltaMaxLiqWad: 20_000_000_000_000_000n,
  cbGammaWad: 150_000_000_000_000_000n,
  cbWindowSec: 3600,
  cbBetaInWad: 500_000_000_000_000_000n,
  tLockSec: 120,
  dustLoanUnits: 50_000_000n, // 50 USDT
};

export const MARKET_TSTON_USDT: MarketConfig = {
  marketId: 1,
  name: 'tsTON / USDT',
  colSymbol: 'tsTON',
  loanSymbol: 'USDT',
  colDecimals: 9,
  loanDecimals: 6,
  colFeedId: 2,
  loanFeedId: 1,
  lltvWad: 750_000_000_000_000_000n, // tighter for LST depeg risk
  hfTargetWad: 1_050_000_000_000_000_000n,
  hfCritWad: 940_000_000_000_000_000n,
  lifMinWad: 1_030_000_000_000_000_000n,
  lifMaxWad: 1_100_000_000_000_000_000n,
  epsilonWad: 20_000_000_000_000_000n,
  phiLiqWad: 100_000_000_000_000_000n,
  reserveFactorWad: 100_000_000_000_000_000n,
  uStarWad: 880_000_000_000_000_000n,
  kDWad: 4_000_000_000_000_000_000n,
  kUWad: 6_000_000_000_000_000_000n,
  kPWad: 35_000_000_000_000_000_000n,
  dzMaxWad: 350_000_000_000_000_000n,
  rStarMinWad: 5_000_000_000_000_000n,
  rStarMaxWad: 800_000_000_000_000_000n,
  rMinWad: 1_000_000_000_000_000n,
  rMaxWad: 3_000_000_000_000_000_000n,
  alphaBwWad: 2_000_000_000_000_000_000n,
  alphaLiqWad: 1_000_000_000_000_000_000n,
  gammaOracleWad: 250_000_000_000_000n,
  tMaxBw: 60,
  tMaxLiq: 120,
  deltaMaxLiqWad: 15_000_000_000_000_000n,
  cbGammaWad: 150_000_000_000_000_000n,
  cbWindowSec: 3600,
  cbBetaInWad: 500_000_000_000_000_000n,
  tLockSec: 120,
  dustLoanUnits: 50_000_000n, // 50 USDT
};

export const MARKET_TSTON_TON: MarketConfig = {
  marketId: 2,
  name: 'tsTON / TON',
  colSymbol: 'tsTON',
  loanSymbol: 'TON',
  colDecimals: 9,
  loanDecimals: 9,
  colFeedId: 2,
  loanFeedId: 0,
  lltvWad: 940_000_000_000_000_000n,
  hfTargetWad: 1_030_000_000_000_000_000n,
  hfCritWad: 970_000_000_000_000_000n,
  lifMinWad: 1_010_000_000_000_000_000n,
  lifMaxWad: 1_040_000_000_000_000_000n,
  epsilonWad: 20_000_000_000_000_000n,
  phiLiqWad: 100_000_000_000_000_000n,
  reserveFactorWad: 50_000_000_000_000_000n,
  uStarWad: 920_000_000_000_000_000n,
  kDWad: 4_000_000_000_000_000_000n,
  kUWad: 5_000_000_000_000_000_000n,
  kPWad: 40_000_000_000_000_000_000n,
  dzMaxWad: 300_000_000_000_000_000n,
  rStarMinWad: 5_000_000_000_000_000n,
  rStarMaxWad: 500_000_000_000_000_000n,
  rMinWad: 1_000_000_000_000_000n,
  rMaxWad: 2_000_000_000_000_000_000n,
  alphaBwWad: 2_000_000_000_000_000_000n,
  alphaLiqWad: 1_000_000_000_000_000_000n,
  gammaOracleWad: 250_000_000_000_000n,
  tMaxBw: 60,
  tMaxLiq: 120,
  deltaMaxLiqWad: 10_000_000_000_000_000n,
  cbGammaWad: 200_000_000_000_000_000n,
  cbWindowSec: 3600,
  cbBetaInWad: 500_000_000_000_000_000n,
  tLockSec: 120,
  dustLoanUnits: 10_000_000_000n, // 10 TON
};

export const ALL_MARKETS: readonly MarketConfig[] = [
  MARKET_TON_USDT,
  MARKET_TSTON_USDT,
  MARKET_TSTON_TON,
];
