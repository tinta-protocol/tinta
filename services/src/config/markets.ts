export const WAD = 1_000_000_000_000_000_000n; // 10^18
export const RAY = 1_000_000_000_000_000_000_000_000_000n; // 10^27
export const VIRTUAL_SHARES = 1_000_000n;
export const VIRTUAL_ASSETS = 1n;
export const DOM_ORACLE = Buffer.from('AEGISORC', 'ascii');

export const FEED_IDS = {
  TON: 0,
  USDT: 1,
  TSTON: 2,
} as const;

export const FEED_SYMBOLS: Record<number, string> = {
  [FEED_IDS.TON]: 'TON/USD',
  [FEED_IDS.USDT]: 'USDT/USD',
  [FEED_IDS.TSTON]: 'tsTON/USD',
};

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
  alphaBwWad: bigint;
  alphaLiqWad: bigint;
  gammaOracleWad: bigint;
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
  name: 'GRAM / USDT',
  colSymbol: 'TON',
  loanSymbol: 'USDT',
  colDecimals: 9,
  loanDecimals: 6,
  colFeedId: FEED_IDS.TON,
  loanFeedId: FEED_IDS.USDT,
  lltvWad: 770_000_000_000_000_000n,
  hfTargetWad: 1_050_000_000_000_000_000n,
  hfCritWad: 940_000_000_000_000_000n,
  lifMinWad: 1_030_000_000_000_000_000n,
  lifMaxWad: 1_100_000_000_000_000_000n,
  epsilonWad: 20_000_000_000_000_000n,
  phiLiqWad: 100_000_000_000_000_000n,
  reserveFactorWad: 100_000_000_000_000_000n,
  uStarWad: 850_000_000_000_000_000n,
  alphaBwWad: 2_000_000_000_000_000_000n,
  alphaLiqWad: 1_000_000_000_000_000_000n,
  gammaOracleWad: 20_000_000_000_000_000n,
  tMaxBw: 60,
  tMaxLiq: 120,
  deltaMaxLiqWad: 20_000_000_000_000_000n,
  cbGammaWad: 150_000_000_000_000_000n,
  cbWindowSec: 3600,
  cbBetaInWad: 500_000_000_000_000_000n,
  tLockSec: 120,
  dustLoanUnits: 50_000_000n,
};

export const MARKET_TSTON_USDT: MarketConfig = {
  marketId: 1,
  name: 'tsTON / USDT',
  colSymbol: 'tsTON',
  loanSymbol: 'USDT',
  colDecimals: 9,
  loanDecimals: 6,
  colFeedId: FEED_IDS.TSTON,
  loanFeedId: FEED_IDS.USDT,
  lltvWad: 750_000_000_000_000_000n,
  hfTargetWad: 1_050_000_000_000_000_000n,
  hfCritWad: 940_000_000_000_000_000n,
  lifMinWad: 1_030_000_000_000_000_000n,
  lifMaxWad: 1_100_000_000_000_000_000n,
  epsilonWad: 20_000_000_000_000_000n,
  phiLiqWad: 100_000_000_000_000_000n,
  reserveFactorWad: 100_000_000_000_000_000n,
  uStarWad: 880_000_000_000_000_000n,
  alphaBwWad: 2_000_000_000_000_000_000n,
  alphaLiqWad: 1_000_000_000_000_000_000n,
  gammaOracleWad: 20_000_000_000_000_000n,
  tMaxBw: 60,
  tMaxLiq: 120,
  deltaMaxLiqWad: 15_000_000_000_000_000n,
  cbGammaWad: 150_000_000_000_000_000n,
  cbWindowSec: 3600,
  cbBetaInWad: 500_000_000_000_000_000n,
  tLockSec: 120,
  dustLoanUnits: 50_000_000n,
};

export const MARKET_TSTON_TON: MarketConfig = {
  marketId: 2,
  name: 'tsTON / GRAM',
  colSymbol: 'tsTON',
  loanSymbol: 'TON',
  colDecimals: 9,
  loanDecimals: 9,
  colFeedId: FEED_IDS.TSTON,
  loanFeedId: FEED_IDS.TON,
  lltvWad: 940_000_000_000_000_000n,
  hfTargetWad: 1_030_000_000_000_000_000n,
  hfCritWad: 970_000_000_000_000_000n,
  lifMinWad: 1_010_000_000_000_000_000n,
  lifMaxWad: 1_040_000_000_000_000_000n,
  epsilonWad: 20_000_000_000_000_000n,
  phiLiqWad: 100_000_000_000_000_000n,
  reserveFactorWad: 50_000_000_000_000_000n,
  uStarWad: 920_000_000_000_000_000n,
  alphaBwWad: 2_000_000_000_000_000_000n,
  alphaLiqWad: 1_000_000_000_000_000_000n,
  gammaOracleWad: 15_000_000_000_000_000n,
  tMaxBw: 60,
  tMaxLiq: 120,
  deltaMaxLiqWad: 10_000_000_000_000_000n,
  cbGammaWad: 200_000_000_000_000_000n,
  cbWindowSec: 3600,
  cbBetaInWad: 500_000_000_000_000_000n,
  tLockSec: 120,
  dustLoanUnits: 10_000_000_000n,
};

export const ALL_MARKETS: readonly MarketConfig[] = [
  MARKET_TON_USDT,
  MARKET_TSTON_USDT,
  MARKET_TSTON_TON,
];

export function getMarketConfig(marketId: number): MarketConfig {
  const m = ALL_MARKETS.find((x) => x.marketId === marketId);
  if (!m) throw new Error(`Unknown marketId: ${marketId}`);
  return m;
}
