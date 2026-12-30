import * as fs from 'fs';
import * as os from 'os';
import * as http from 'http';
import * as path from 'path';
import * as vm from 'vm';
import { createHash } from 'crypto';
import { spawnSync } from 'child_process';
import { EventEmitter } from 'events';
import { Address, beginCell, Cell, contractAddress, TupleItem, TupleReader } from '@ton/core';
import {
  ALL_MARKETS,
  FEED_IDS,
  MARKET_TON_USDT,
  MARKET_TSTON_TON,
  MARKET_TSTON_USDT,
  VIRTUAL_ASSETS,
  VIRTUAL_SHARES,
  WAD,
} from '../src/config/markets';
import {
  aggregateFeed,
  computeConservativeBand,
  muldiv,
  muldivC,
  PriceQuote,
} from '../src/oracle-relayer/aggregator';
import {
  buildEpochBundle,
  hashOracleEpochPayload,
  hashOracleLeaf,
  OracleMerkleTree,
} from '../src/oracle-relayer/epochBuilder';
import {
  computeDynamicLif,
  scanPosition,
  toAssetsCeil,
  toAssetsFloor,
  toSharesCeil,
  toSharesFloor,
  valueInWad,
} from '../src/liquidator/scanner';
import {
  canonicalizeOwner,
  LiquidationCandidate,
  PolicyEngine,
} from '../src/liquidator/policyEngine';
import {
  createDefaultIndexerState,
  createIndexerServer,
  deriveAlerts,
} from '../src/indexer/server';
import { escapeHtml, parseMarketPatch, sanitizeAmountInput } from '../src/tma/src/sanitize';
import {
  ASCII_APP_LOCKED_CONFIG,
  ASCII_BG_INTENSITY,
  ASCII_CELL_MED,
  ASCII_CELL_PRESETS,
  ASCII_PALETTE_PRISM,
  ASCII_PATTERN_FLOW,
  ASCII_SHADER_LOCKED_CONFIG,
} from '../src/tma/src/asciiShader';
import {
  AegisTonRpc,
  assertOracleEpochTimestampBounds,
  buildLiquidateForwardPayload,
  buildOracleUpdateEpoch,
  buildOracleUpdateEpochBody,
  computeOracleEpochPayloadHash,
  computeOracleEpochPayloadHashWithInlinePools,
  createTonClientTransport,
  decodeCircuitBreakerState,
  decodeEpochState,
  decodeEscrowCounts,
  decodeGovState,
  decodeIrmState,
  decodeOracleState,
  decodePoolState,
  decodePositionState,
  decodePqState,
  packAddressListCell,
  packDualOracleProofCell,
  packOracleProofCell,
  packQuorumSigListCell,
  packWotsSignatureCell,
  TonRpcError,
  TonRpcTransport,
  WotsSignature,
} from '../src/ton/tonRpc';
import {
  collectQuotes,
  createBinanceAdapter,
  createDeDustSpotAdapter,
  createOkxAdapter,
  createProductPriceAdapter,
  createPythHermesAdapter,
  createStonFiSpotAdapter,
  createTonstakersAdapter,
  DEFAULT_PYTH_PRICE_IDS,
  FetchLike,
  parsePositiveDecimalToWad,
  PriceSourceAdapter,
} from '../src/oracle-relayer/priceSources';
import {
  AlertDispatcher,
  AlertEvent,
  AlertSender,
  deriveOperationalAlerts,
  TelegramBotSender,
  WebhookSender,
} from '../src/alerts/notifier';
import {
  BIGINT_TAG,
  CheckpointStore,
  parseJsonBigInt,
  readJsonFile,
  stringifyJsonBigInt,
  writeJsonAtomic,
} from '../src/runtime/checkpoint';
import {
  indexerStateToOperationalSnapshot,
  loadIndexerDaemonConfig,
} from '../src/runtime/indexerDaemon';
import {
  createInitialOracleCheckpoint,
  createOracleFeedAdapters,
  loadOracleDaemonConfig,
  OracleDaemon,
  OracleCheckpointV1,
} from '../src/runtime/oracleDaemon';
import {
  LiquidatorDaemon,
  loadLiquidatorDaemonConfig,
  LiquidationOpportunityProvider,
} from '../src/runtime/liquidatorDaemon';
import {
  createAlertDispatcherFromEnv,
  DaemonLogger,
  startDaemon,
} from '../src/runtime/daemon';
import {
  AEGIS_KEYSTORE_FORMAT,
  AEGIS_KEYSTORE_KDF,
  AEGIS_KEYSTORE_KDF_ITERATIONS,
  AEGIS_KEYSTORE_LOCK_NAME,
  AEGIS_KEYSTORE_STORAGE_KEY,
  AegisPqKeystoreV1,
  AegisPqKeystoreVault,
  AegisWasmLike,
  KeystoreLockUnavailableError,
  buildAegisPqKeystoreAad,
  computeAegisKeystoreFingerprint,
  computeAegisPqXmssRoot,
  createAegisPqKeystore,
  decryptAegisPqKeystore,
  decryptKeystore,
  EncryptedKeystoreVault,
  encryptKeystore,
  exportAegisPqKeystoreJson,
  exportKeystoreJson,
  extractCommittedKeystoreFromError,
  FourSlotLeafTracker,
  generateAegisPqKeystore,
  importAegisPqKeystoreJson,
  importKeystoreJson,
  KEYSTORE_STORAGE_KEY,
  LEAF_TRACKER_STORAGE_KEY,
  LeafExhaustedError,
  LeafReuseError,
  LeafStateError,
  makeFourSlotLeafState,
  PqMasterSecretV1,
  reencryptAegisPqKeystore,
  reserveNextAegisPqKeystoreLeaf,
  sha256Hex,
  signAegisPqWots,
  signWithAegisPqKeystore,
  signWithAegisPqKeystoreFromVault,
  StaleKeystoreError,
  StorageLike,
  validateAegisPqKeystore,
  validateEncryptedKeystore,
  verifyAegisPqSignature,
  verifyAegisPqWots,
  withAegisKeystoreLock,
} from '../src/tma/src/pqKeystore';
import {
  bytesToHex as wasmBytesToHex,
  loadAegisWasm,
} from '../src/tma/src/wasm/aegisWasm';
import {
  AegisIndexerClient,
  buildDemoOracleDualProof,
  clearUnsupportedHistoryBaseUrls,
  computeMarketMetrics,
  createDemoV1SunsetUpgradeRegistry,
  createIndexerClient,
  DEFAULT_LOCAL_API_BASE_URL,
  DEFAULT_MARKET_RSTAR_APR_PCT,
  loadRegistryStatus,
  DEMO_ACCOUNT,
  DEMO_ADDRESS,
  DEMO_HEALTH,
  DEMO_MARKETS,
  DEMO_MARKETS_RESPONSE,
  DEMO_MIGRATION_DEADLINE,
  DEMO_REGISTRY,
  DEMO_REGISTRY_UPGRADE,
  parseHealthResponse,
  parseMarketHistoryResponse,
  parseMarketTelemetry,
  parseMarketsResponse,
  parseOracleDualProofResponse,
  parseProtocolRegistryResponse,
  parseRegistryMarket,
  parseSecurityGuardsTelemetry,
  parseUserAccountResponse,
  parseUserPositionRecord,
  getConfiguredDefaultNetwork,
  resolveDefaultApiBaseUrl,
  resolveDefaultNetworkMode,
  resolveTestnetApiBaseUrl,
  validateApiBaseUrl,
} from '../src/tma/src/apiClient';
import {
  DILUTED_APR_NOTE,
  projectQuickYield,
} from '../src/tma/src/quickYield';
import {
  MIN_KEYSTORE_PASSWORD_LENGTH,
  PASSWORD_TOO_SHORT_ERROR,
  newKeystorePasswordError,
} from '../src/tma/src/passwordPolicy';
import {
  MARKETS_OFFLINE_LABEL,
  PREVIEW_BADGE_LABEL,
  PREVIEW_CAPTION,
  buildRegistryExplorerLinks,
  explorerNetworkForMode,
  isIndexerUnavailable,
  isPreviewRegistry,
  shouldShowRegistryExplorer,
  tonExplorerAddressUrl,
} from '../src/tma/src/registryStatus';
import { BrowserBuffer } from '../src/tma/src/bufferShim';
import {
  assertBasechainPoolAddress,
  assertNonZeroCodeHash,
  buildMigrationStep1ExitTx,
  buildMigrationStep2DepositTx,
  collectUpgradeMarkets,
  derivePlaceholderUserPosition,
  formatMigrationDeadlineRemaining,
  formatMigrationDeadlineUtc,
  hasUpgradeAvailable,
  MigrationPanelError,
  renderMigrationSection,
  selectPositionForPool,
  selectUpgradeRegistryMarkets,
  selectV1MigrationPosition,
  verifyRegistryMarket,
} from '../src/tma/src/migrationPanel';
import {
  canonicalizeTonAddress,
  createWalletAdapter,
  DEFAULT_TEST_WALLET_ADDRESS,
  detectInjectedTonConnect,
  toTonConnectRequest,
  validateTonAddress,
} from '../src/tma/src/walletAdapter';
import {
  clearLivePricesCache,
  fetchLiveMarketPrices,
  fetchLivePairPriceHistory,
  fetchSwapPairPriceHistory,
  fetchWalletTokenBalances,
  getCachedLivePrices,
  resolveWalletJettonMasters,
  type LiveMarketPricesSnapshot,
  type LivePriceHistoryResult,
  type PriceTimeframe,
} from '../src/tma/src/livePrices';
import {
  buildPoolSeries,
  drawMiniSparkline,
  drawPoolChart,
  formatPoolHoverTimestampLabel,
  formatPoolTimestampLabel,
  poolChartClientDxToPlotFraction,
  poolChartClientXToPlotNormX,
  type PoolChartDrawOptions,
  type PoolChartPoint,
} from '../src/tma/src/poolChart';
import {
  activatePqKeyOnChain,
  buildPosInitPrompt,
  buildTerminalBuilderCard,
  checkAmountAgainstAvailableBalance,
  createTradeActions,
  ensureLivePriceHistory,
  evaluatePosInitRequirement,
  formatExchangeChartTime,
  friendlyWalletError,
  normalizeMarketHistoryPoints,
  poolChartPointsFromRealHistory,
  priceSeriesForChart,
  priceSeriesFromHistory,
  redrawExchangeChart,
  sessionBuiltAmountDetails,
  validateOracleProofFreshness,
  type TradeViewContext,
} from '../src/tma/src/app/tradeView';
import {
  buildMarketRow,
  drawMarketSparklines,
  type MarketsViewContext,
} from '../src/tma/src/app/marketsView';
import { actionApplyCustomUrl, actionRefreshLivePrices } from '../src/tma/src/app/settingsPanels';
import {
  fetchOnchainPqState,
  fetchTonApiMarketHistory,
  onchainMarketEventsUrl,
  onchainPqStateUrl,
  parseOnchainPqStateResponse,
  parseTonApiHistoryEvents,
  tonviewerTxUrl,
} from '../src/tma/src/app/onchainHistory';
import {
  displayPairLabel,
  displayTokenSubtitle,
  displayTokenSymbol,
  fmtCompactUsd,
  fmtPct,
  fmtPriceUsd,
  formatAgeSec,
  formatTimeShort,
  parseIndexedUnits,
  shortAddr,
  unitsToNumber,
} from '../src/tma/src/app/format';
import {
  buildStonFiSwapTx,
  MAX_STONFI_REFERRAL_BPS,
  OFFICIAL_STONFI_PTON_ALLOWLIST,
  OFFICIAL_STONFI_ROUTER_ALLOWLIST,
  resolveStonFiReferralConfig,
  simulateStonFiSwap,
  STONFI_ATTRIBUTION,
  STONFI_TOKENS,
  type StonFiSwapSimulation,
} from '../src/tma/src/stonfiClient';
import { I18N, localizeActionLabel } from '../src/tma/src/app/i18n';
import { buildArrowSvg, buildChevronSvg, buildSettingsGearSvg } from '../src/tma/src/app/dom';
import {
  applyLocalTestAction,
  computeLiquidationMetrics,
  createInitialLocalTestLedger,
  getAvailableActionBalance,
  resolvePendingWdColAssetsTokens,
  resolvePendingWdColAssetsUnits,
} from '../src/tma/src/app/localLedger';
import {
  createSwapViewState,
  executeSwap,
  redrawSwapChart,
  type SwapViewContext,
} from '../src/tma/src/app/swapView';
import {
  expectedChainForMode,
  isSwapNetworkAllowed,
  isWalletChainMismatch,
  networkMismatchTargetMode,
  swapNetworkBlockReason,
} from '../src/tma/src/networkGuard';
import {
  buildRecoveryModal,
  decodeRecoveryCode,
  encodeRecoveryCode,
  RECOVERY_CODE_PREFIX,
} from '../src/tma/src/app/recoveryModal';
import { buildPqKeyModal } from '../src/tma/src/app/pqKeyModal';
import {
  computeIrmRates,
  deriveRStarAprPct,
  drawIrmChart,
  resolveMarketIrmParams,
} from '../src/tma/src/irmChart';
import {
  DEMO_SCREENED_AT,
  DEMO_SANCTIONED_ADDRESS,
  getKytDisclaimer,
  getKytDisplayStatus,
  KYT_DISCLAIMER,
  KYT_STATUS_LABELS,
  KytClientError,
  parseKytScreenResponse,
  runKytGatedAction,
  screenAddress,
  screenTransactionActors,
} from '../src/tma/src/kytClient';
import {
  actionRequiresPqSignature,
  buildBorrowTx,
  buildDepositColTx,
  buildEmergencyExitTx,
  buildJettonForwardPayload,
  buildPosInitTx,
  buildRepayTx,
  buildSupplyTx,
  buildTransaction,
  buildWithdrawColTx,
  buildWithdrawSupTx,
  canUseOneClickWtonWrap,
  computeBorrowPayloadHash,
  computeEmergencyExitPayloadHash,
  computeWithdrawPayloadHash,
  convertAssetsToShares,
  deriveUserJettonWalletAddress,
  expectedNetworkIdForMode,
  generateRandomOpId,
  getDefaultPoolAddress,
  getDefaultUserPositionAddress,
  getTxMarketConfig,
  HF_INFINITY_WAD,
  isDeterministicUserPositionPlaceholder,
  isPlaceholderAddress,
  isTonConnectChainMismatch,
  OP_POS_INIT,
  packWotsSignatureCell as packPqWotsSignatureCell,
  resolveMarketShareTotals,
  resolveNetworkId,
  simulateHealthFactor,
  simulateHf,
  toAssetsCeil as txToAssetsCeil,
  toAssetsFloor as txToAssetsFloor,
  toSharesCeil as txToSharesCeil,
  toSharesFloor as txToSharesFloor,
  TX_ACTIONS,
  TX_GAS,
  TX_MARKETS,
  TX_OPCODES,
  validateActionPreSign,
  WotsSignatureInput,
  type HfSimAction,
  type SimPoolState,
  type SimPositionState,
  type SimPrices,
} from '../src/tma/src/txBuilder';

const mockTonConnectUiConstructorOptions: unknown[] = [];
jest.mock('@tonconnect/ui', () => ({
  THEME: { DARK: 'DARK' },
  TonConnectUI: class {
    connected = false;
    account = null;
    wallet = null;
    uiOptions: unknown = null;
    constructor(options: unknown) {
      mockTonConnectUiConstructorOptions.push(options);
    }
    onStatusChange(): () => void {
      return () => undefined;
    }
    openModal = jest.fn(async () => undefined);
    closeModal = jest.fn();
    disconnect = jest.fn(async () => undefined);
    sendTransaction = jest.fn(async () => ({ boc: 'mock-boc' }));
  },
}));

const wad = (v: number): bigint => BigInt(Math.round(v * 1e6)) * 1_000_000_000_000n;

function httpGetJson(url: string): Promise<{ status: number; body: any }> {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => {
          resolve({ status: res.statusCode ?? 0, body: JSON.parse(data) });
        });
      })
      .on('error', reject);
  });
}

describe('Oracle Relayer (Median + MAD + Epoch Merkle)', () => {
  const nowTs = 1_766_260_000;

  it('rejects 2/5 Byzantine outliers [0.01, 4.99, 5.00, 5.01, 1000.0]', () => {
    const quotes: PriceQuote[] = [
      { sourceId: 'byz-low', priceWad: wad(0.01), sigmaWad: wad(0.001), sampleTs: nowTs - 2 },
      { sourceId: 'ok-1', priceWad: wad(4.99), sigmaWad: wad(0.005), sampleTs: nowTs - 3 },
      { sourceId: 'ok-2', priceWad: wad(5.0), sigmaWad: wad(0.005), sampleTs: nowTs - 1 },
      { sourceId: 'ok-3', priceWad: wad(5.01), sigmaWad: wad(0.005), sampleTs: nowTs - 2 },
      { sourceId: 'byz-high', priceWad: wad(1000.0), sigmaWad: wad(0.001), sampleTs: nowTs - 2 },
    ];
    const agg = aggregateFeed(FEED_IDS.TON, quotes, {
      nowTs,
      maxAgeSec: 60,
      sigmaFloorWad: 1_000_000_000_000_000n,
      alphaWad: WAD,
    });
    expect(agg.medianPriceWad).toBe(wad(5.0));
    expect(agg.usedSources).toBe(3);
    expect(agg.rejectedSources).toContain('byz-low');
    expect(agg.rejectedSources).toContain('byz-high');
    expect(agg.pColLowWad).toBeLessThan(agg.medianPriceWad);
    expect(agg.pDebtHighWad).toBeGreaterThan(agg.medianPriceWad);
  });

  it('filters stale quotes and enforces sigma_floor', () => {
    const quotes: PriceQuote[] = [
      { sourceId: 'stale', priceWad: wad(9.0), sigmaWad: wad(0.001), sampleTs: nowTs - 120 },
      { sourceId: 'fresh-1', priceWad: wad(1.0), sigmaWad: 0n, sampleTs: nowTs - 5 },
      { sourceId: 'fresh-2', priceWad: wad(1.0), sigmaWad: 0n, sampleTs: nowTs - 4 },
    ];
    const agg = aggregateFeed(FEED_IDS.USDT, quotes, {
      nowTs,
      maxAgeSec: 60,
      minSources: 2, // explicitly opted into 2-source mode (H-8 default is 3)
      sigmaFloorWad: 1_000_000_000_000_000n, // 10 bps
    });
    expect(agg.rejectedSources).toEqual(['stale']);
    expect(agg.usedSources).toBe(2);
    expect(agg.medianPriceWad).toBe(wad(1.0));
    expect(agg.sigma0Wad).toBe(1_000_000_000_000_000n);
  });

  it('builds epoch Merkle bundle matching cross-language Rust/TS golden vector', () => {
    const tonFeed = {
      feedId: 0,
      symbol: 'TON/USD',
      medianPriceWad: 5_250_000_000_000_000_000n,
      sigmaMadWad: 10_000_000_000_000_000n,
      sigma0Wad: 10_000_000_000_000_000n,
      sampleTs: 1766259990,
      usedSources: 3,
      rejectedSources: [],
      pColLowWad: 5_240_000_000_000_000_000n,
      pDebtHighWad: 5_260_000_000_000_000_000n,
      relativeSpreadWad: 2_000_000_000_000_000n,
    };
    const usdtFeed = {
      ...tonFeed,
      feedId: 1,
      symbol: 'USDT/USD',
      medianPriceWad: 1_000_000_000_000_000_000n,
      sigma0Wad: 500_000_000_000_000n,
      sampleTs: 1766259991,
    };
    const tstonFeed = {
      ...tonFeed,
      feedId: 2,
      symbol: 'tsTON/USD',
      medianPriceWad: 5_565_000_000_000_000_000n,
      sigma0Wad: 15_000_000_000_000_000n,
      sampleTs: 1766259992,
    };

    const bundle = buildEpochBundle(42n, 1766259995, [tstonFeed, tonFeed, usdtFeed]);
    expect(bundle.rootHex).toBe('cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51');
    expect(bundle.epochPayloadHashHex).toBe(
      '6c32588ff0c9fd4af6cc7c364f39514b737d24c0aae5cbbcc07495be70851fd4'
    );

    for (const feedId of [0, 1, 2]) {
      const proof = bundle.proofsByFeed.get(feedId)!;
      expect(OracleMerkleTree.verifyProof(proof, bundle.root)).toBe(true);
      expect(
        OracleMerkleTree.verifyProof({ ...proof, priceWad: proof.priceWad + 1n }, bundle.root)
      ).toBe(false);
    }
  });
});

describe('Liquidator Scanner & Tether-style PolicyEngine', () => {
  const nowTs = 1_766_260_000;

  it('scans underwater positions across all 3 markets and computes Exact-to-Target-HF', () => {
    const cases = [
      {
        market: MARKET_TON_USDT,
        colAmt: 100n * 1_000_000_000n, // 100 TON @ $5 = $500, LLTV 77% => max $385
        debtAmt: 400n * 1_000_000n, // $400 debt => HF ~ 0.96
        colFeed: { feedId: 0, priceWad: wad(5.0), sigma0Wad: wad(0.01), sampleTs: nowTs - 5 },
        loanFeed: { feedId: 1, priceWad: wad(1.0), sigma0Wad: wad(0.001), sampleTs: nowTs - 5 },
      },
      {
        market: MARKET_TSTON_USDT,
        colAmt: 100n * 1_000_000_000n, // 100 tsTON @ $5.30 = $530, LLTV 75% => max $397.5
        debtAmt: 410n * 1_000_000n, // $410 debt => HF ~ 0.96
        colFeed: { feedId: 2, priceWad: wad(5.3), sigma0Wad: wad(0.01), sampleTs: nowTs - 5 },
        loanFeed: { feedId: 1, priceWad: wad(1.0), sigma0Wad: wad(0.001), sampleTs: nowTs - 5 },
      },
      {
        market: MARKET_TSTON_TON,
        colAmt: 1000n * 1_000_000_000n, // 1000 tsTON @ $5.30 = $5300, LLTV 94% => max $4982
        debtAmt: 1020n * 1_000_000_000n, // 1020 TON @ $5 = $5100 => HF ~ 0.97
        colFeed: { feedId: 2, priceWad: wad(5.3), sigma0Wad: wad(0.005), sampleTs: nowTs - 5 },
        loanFeed: { feedId: 0, priceWad: wad(5.0), sigma0Wad: wad(0.005), sampleTs: nowTs - 5 },
      },
    ];

    for (const c of cases) {
      const opp = scanPosition(
        c.market,
        {
          marketId: c.market.marketId,
          cTotal: c.colAmt,
          cShares: c.colAmt * 1_000_000n,
          bTotal: c.debtAmt,
          bShares: c.debtAmt * 1_000_000n,
          sTotal: c.debtAmt * 2n,
          sShares: c.debtAmt * 2_000_000n,
          rReserve: 0n,
          badDebtSocialized: 0n,
          haltedInsolvent: false,
          paused: false,
        },
        {
          marketId: c.market.marketId,
          owner: `UQUser${c.market.marketId}`,
          colShares: c.colAmt * 1_000_000n,
          supShares: 0n,
          debtShares: c.debtAmt * 1_000_000n,
          pendingWdCol: 0n,
          pendingWdSup: 0n,
        },
        c.colFeed,
        c.loanFeed,
        nowTs
      );
      expect(opp.isLiquidatable).toBe(true);
      expect(opp.healthFactorWad).toBeLessThan(WAD);
      expect(opp.seizeAmountColUnits).toBeGreaterThan(0n);
      expect(opp.expectedProfitUsdWad).toBeGreaterThan(0n);
      expect(opp.lifWad).toBeGreaterThanOrEqual(c.market.lifMinWad);
      expect(opp.lifWad).toBeLessThanOrEqual(c.market.lifMaxWad);
    }
  });

  it('blocks unsafe/unprofitable/duplicate liquidations and allows safe profitable ones', () => {
    const engine = new PolicyEngine({
      minMarginUsdWad: wad(1.0),
      cooldownSec: 30,
      maxGlobalTxPerMinute: 10,
    });
    const borrower = `0:${'01'.repeat(32)}`;

    const base = (marketId: number): LiquidationCandidate => ({
      marketId,
      owner: borrower,
      healthFactorWad: wad(0.95),
      oracleAgeSec: 10,
      maxOracleAgeSec: 120,
      relativeSpreadWad: wad(0.005),
      maxRelativeSpreadWad: 20_000_000_000_000_000n,
      debtAmt: 500_000_000n,
      seizeAmt: 110_000_000_000n,
      expectedProfitUsdWad: wad(12.0),
      gasCostUsdWad: wad(0.5),
      marketHaltedInsolvent: false,
      nowTs,
    });

    // Safe across all 3 markets
    for (const m of ALL_MARKETS) {
      const decision = engine.evaluate(base(m.marketId), false);
      expect(decision.allow).toBe(true);
      expect(decision.reasons).toEqual([]);
    }

    // Individual safety rejections
    expect(
      engine.evaluate({ ...base(0), healthFactorWad: wad(1.02) }).reasons
    ).toContain('ERR_HEALTHY_POSITION');
    expect(
      engine.evaluate({ ...base(0), oracleAgeSec: 125 }).reasons
    ).toContain('ERR_ORACLE_STALE');
    expect(
      engine.evaluate({ ...base(0), relativeSpreadWad: wad(0.03) }).reasons
    ).toContain('ERR_ORACLE_SPREAD_HIGH');
    expect(
      engine.evaluate({ ...base(0), seizeAmt: 0n }).reasons
    ).toContain('ERR_ZERO_SEIZE_VALUE');
    expect(
      engine.evaluate({ ...base(0), debtAmt: 0n }).reasons
    ).toContain('ERR_ZERO_DEBT');
    expect(
      engine.evaluate({ ...base(0), expectedProfitUsdWad: wad(1.2), gasCostUsdWad: wad(0.5) }).reasons
    ).toContain('ERR_UNPROFITABLE');
    expect(
      engine.evaluate({ ...base(0), marketHaltedInsolvent: true }).reasons
    ).toContain('ERR_MARKET_HALTED_INSOLVENT');

    // Stateful duplicate / cooldown suppression
    const first = engine.evaluate(base(0), true);
    expect(first.allow).toBe(true);

    const dup = engine.evaluate({ ...base(0), nowTs: nowTs + 5 });
    expect(dup.allow).toBe(false);
    expect(dup.reasons).toContain('ERR_DUPLICATE_IN_FLIGHT');
    expect(dup.reasons).toContain('ERR_COOLDOWN_ACTIVE');

    engine.markSettled(0, borrower);
    const afterCooldown = engine.evaluate({ ...base(0), nowTs: nowTs + 31 });
    expect(afterCooldown.allow).toBe(true);
  });
});

describe('Indexer HTTP Server Integration', () => {
  let server: http.Server;
  let baseUrl: string;

  beforeAll(async () => {
    const state = createDefaultIndexerState(1_766_260_000);
    // Trigger a CB threshold alert on market 2 as well for coverage
    state.markets[2].cbUtilizationPct = 104.2;
    server = createIndexerServer(state);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected TCP address');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it('serves /health, /markets, /positions/:addr, and /alerts (CB + quarantine)', async () => {
    const health = await httpGetJson(`${baseUrl}/health`);
    expect(health.status).toBe(200);
    expect(health.body.status).toBe('ok');
    expect(health.body.marketsCount).toBe(3);
    expect(health.body.pqTlsRecommended).toBe('X25519MLKEM768');

    const markets = await httpGetJson(`${baseUrl}/markets`);
    expect(markets.status).toBe(200);
    expect(markets.body.epochRootHex).toMatch(/^[0-9a-f]{64}$/);
    expect(markets.body.markets).toHaveLength(3);
    expect(markets.body.markets.map((m: any) => m.lltvPct)).toEqual([77, 75, 94]);

    const pos = await httpGetJson(
      `${baseUrl}/positions/UQDemoAegisPQ0000000000000000000000000000000001`
    );
    expect(pos.status).toBe(200);
    expect(pos.body.slots).toHaveLength(4);
    expect(pos.body.positions).toHaveLength(2);

    const missing = await httpGetJson(`${baseUrl}/positions/UQDoesNotExist`);
    expect(missing.status).toBe(404);

    const alerts = await httpGetJson(`${baseUrl}/alerts`);
    expect(alerts.status).toBe(200);
    const types = alerts.body.alerts.map((a: any) => a.type);
    expect(types).toContain('CB_WARNING');
    expect(types).toContain('CB_TRIGGERED');
    expect(types).toContain('QUARANTINE_ACTIVE');
  });

  it('rejects malformed URI encoding, prototype keys, invalid chars, and oversized URLs (AEGIS-H5 / L7)', async () => {
    const badPct = await httpGetJson(`${baseUrl}/positions/%E0%A4%A`);
    expect(badPct.status).toBe(400);
    expect(badPct.body.error).toBe('invalid_encoding');

    const badSinglePct = await httpGetJson(`${baseUrl}/positions/%`);
    expect(badSinglePct.status).toBe(400);

    for (const key of ['constructor', 'toString', '__proto__']) {
      const proto = await httpGetJson(`${baseUrl}/positions/${key}`);
      expect(proto.status).toBe(404);
      expect(proto.body.error).toBe('position_not_found');
    }

    const badChars = await httpGetJson(`${baseUrl}/positions/UQBad%3Cscript%3E`);
    expect(badChars.status).toBe(400);
    expect(badChars.body.error).toBe('invalid_address');

    const tooLong = await httpGetJson(`${baseUrl}/positions/${'A'.repeat(2100)}`);
    expect(tooLong.status).toBe(414);

    // Server remains healthy after malformed requests
    const health = await httpGetJson(`${baseUrl}/health`);
    expect(health.status).toBe(200);

    // deriveAlerts uses state.epochTs dynamically (AEGIS-L7)
    const staleState = createDefaultIndexerState(1_766_260_000);
    staleState.markets[1].oracleAgeSec = 1;
    const derived = deriveAlerts(staleState, 1_766_260_200);
    expect(derived.some((a) => a.marketId === 1 && a.type === 'ORACLE_STALE' && a.severity === 'critical')).toBe(true);
  });
});

describe('Security Audit Regression Suite (Services)', () => {
  const nowTs = 1_766_260_000;

  function crc16Ccitt(bytes: Buffer): number {
    let crc = 0;
    for (let i = 0; i < bytes.length; i++) {
      crc ^= bytes[i] << 8;
      for (let b = 0; b < 8; b++) {
        crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
      }
    }
    return crc;
  }

  function makeFriendlyAddr(tag: number, wc: number, hashHex: string): string {
    const buf = Buffer.alloc(36);
    buf[0] = tag;
    buf.writeInt8(wc, 1);
    Buffer.from(hashHex, 'hex').copy(buf, 2);
    buf.writeUInt16BE(crc16Ccitt(buf.subarray(0, 34)), 34);
    return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
  }

  it('rejects NaN/Infinity timestamps, duplicate sourceId, and outlier fallback (AEGIS-M8 / L8)', () => {
    const agg = aggregateFeed(
      FEED_IDS.TON,
      [
        { sourceId: 'bad-nan', priceWad: wad(100.0), sigmaWad: wad(0.001), sampleTs: Number.NaN },
        { sourceId: 'bad-inf', priceWad: wad(100.0), sigmaWad: wad(0.001), sampleTs: Number.POSITIVE_INFINITY },
        { sourceId: 'ok-1', priceWad: wad(5.0), sigmaWad: wad(0.005), sampleTs: nowTs - 2 },
        { sourceId: 'OK-1', priceWad: wad(500.0), sigmaWad: wad(0.005), sampleTs: nowTs - 1 },
        { sourceId: 'ok-2', priceWad: wad(5.0), sigmaWad: wad(0.005), sampleTs: nowTs - 3 },
      ],
      { nowTs, minSources: 2 }
    );
    expect(agg.usedSources).toBe(2);
    expect(agg.medianPriceWad).toBe(wad(5.0));
    expect(agg.rejectedSources).toEqual(expect.arrayContaining(['bad-nan', 'bad-inf', 'OK-1']));

    // Rejects unsafe fallback when outlier rejection leaves < minSources inliers
    expect(() =>
      aggregateFeed(
        FEED_IDS.TON,
        [
          { sourceId: 'a', priceWad: wad(5.0), sigmaWad: wad(0.001), sampleTs: nowTs - 1 },
          { sourceId: 'b', priceWad: wad(5.0), sigmaWad: wad(0.001), sampleTs: nowTs - 1 },
          { sourceId: 'byz', priceWad: wad(5000.0), sigmaWad: wad(0.001), sampleTs: nowTs - 1 },
        ],
        { nowTs, minSources: 3 }
      )
    ).toThrow(/insufficient inlier quotes/);

    expect(() =>
      computeConservativeBand(wad(5.0), wad(0.01), Number.NaN, wad(0.02), WAD)
    ).toThrow(/finite/);

    // AEGIS-L8: reject reserved 0xffff feedId, duplicate feeds, and u128 overflow
    expect(
      () =>
        new OracleMerkleTree([
          { feedId: 0xffff, priceWad: wad(1.0), sigmaWad: wad(0.001), sampleTs: nowTs },
        ])
    ).toThrow(/0xffff/);
    expect(
      () =>
        new OracleMerkleTree([
          { feedId: 0, priceWad: wad(1.0), sigmaWad: wad(0.001), sampleTs: nowTs },
          { feedId: 0, priceWad: wad(2.0), sigmaWad: wad(0.001), sampleTs: nowTs },
        ])
    ).toThrow(/Duplicate/);
    expect(
      () =>
        new OracleMerkleTree([
          { feedId: 0, priceWad: 1n << 128n, sigmaWad: 0n, sampleTs: nowTs },
        ])
    ).toThrow(/u128/);
  });

  it('does not double-subtract pendingWdCol in scanner and caps insolvent repay (AEGIS-M9)', () => {
    const colAmt = 100n * 1_000_000_000n;
    const debtAmt = 300n * 1_000_000n;
    const opp = scanPosition(
      MARKET_TON_USDT,
      {
        marketId: 0,
        cTotal: colAmt * 2n,
        cShares: colAmt * 2_000_000n,
        bTotal: debtAmt,
        bShares: debtAmt * 1_000_000n,
        sTotal: debtAmt * 2n,
        sShares: debtAmt * 2_000_000n,
        rReserve: 0n,
        badDebtSocialized: 0n,
        haltedInsolvent: false,
        paused: false,
      },
      {
        marketId: 0,
        owner: 'UQUser0',
        colShares: colAmt * 1_000_000n, // already excludes pendingWdCol
        supShares: 0n,
        debtShares: debtAmt * 1_000_000n,
        pendingWdCol: colAmt * 1_000_000n,
        pendingWdSup: 0n,
      },
      { feedId: 0, priceWad: wad(5.0), sigma0Wad: wad(0.001), sampleTs: nowTs - 1 },
      { feedId: 1, priceWad: wad(1.0), sigma0Wad: wad(0.001), sampleTs: nowTs - 1 },
      nowTs
    );
    expect(opp.colFreeAmt).toBe(colAmt);
    expect(opp.isLiquidatable).toBe(false);

    // Insolvent position: repay capped at maxDebtPaidByCol
    const smallCol = 10n * 1_000_000_000n; // $50 col vs $300 debt
    const ins = scanPosition(
      MARKET_TON_USDT,
      {
        marketId: 0,
        cTotal: smallCol,
        cShares: smallCol * 1_000_000n,
        bTotal: debtAmt,
        bShares: debtAmt * 1_000_000n,
        sTotal: debtAmt * 2n,
        sShares: debtAmt * 2_000_000n,
        rReserve: 0n,
        badDebtSocialized: 0n,
        haltedInsolvent: false,
        paused: false,
      },
      {
        marketId: 0,
        owner: 'UQUserIns',
        colShares: smallCol * 1_000_000n,
        supShares: 0n,
        debtShares: debtAmt * 1_000_000n,
        pendingWdCol: 0n,
        pendingWdSup: 0n,
      },
      { feedId: 0, priceWad: wad(5.0), sigma0Wad: wad(0.001), sampleTs: nowTs - 1 },
      { feedId: 1, priceWad: wad(1.0), sigma0Wad: wad(0.001), sampleTs: nowTs - 1 },
      nowTs
    );
    expect(ins.isLiquidatable).toBe(true);
    expect(ins.seizeAmountColUnits).toBe(smallCol);
    expect(ins.repayAmountLoanUnits).toBeLessThan(debtAmt);
  });

  it('canonicalizes EQ/UQ/raw owner addresses and blocks NaN/negative gas/stale in PolicyEngine (AEGIS-M9)', () => {
    const hashHex = 'ab'.repeat(32);
    const eqAddr = makeFriendlyAddr(0x11, 0, hashHex);
    const uqAddr = makeFriendlyAddr(0x51, 0, hashHex);
    const rawAddr = `0:${hashHex}`;
    expect(canonicalizeOwner(eqAddr)).toBe(rawAddr);
    expect(canonicalizeOwner(uqAddr)).toBe(rawAddr);

    const engine = new PolicyEngine({
      minMarginUsdWad: wad(1.0),
      cooldownSec: 30,
      maxGlobalTxPerMinute: 10,
      inFlightTtlSec: 60,
    });
    const base: LiquidationCandidate = {
      marketId: 0,
      owner: eqAddr,
      healthFactorWad: wad(0.95),
      oracleAgeSec: 5,
      maxOracleAgeSec: 120,
      relativeSpreadWad: wad(0.005),
      maxRelativeSpreadWad: wad(0.02),
      debtAmt: 500_000_000n,
      seizeAmt: 110_000_000_000n,
      expectedProfitUsdWad: wad(12.0),
      gasCostUsdWad: wad(0.5),
      marketHaltedInsolvent: false,
      nowTs,
    };

    expect(engine.evaluate(base, true).allow).toBe(true);
    expect(engine.evaluate({ ...base, owner: uqAddr, nowTs: nowTs + 5 }).reasons).toContain(
      'ERR_DUPLICATE_IN_FLIGHT'
    );
    expect(engine.evaluate({ ...base, owner: rawAddr, nowTs: nowTs + 5 }).reasons).toContain(
      'ERR_DUPLICATE_IN_FLIGHT'
    );
    // In-flight TTL expiry releases wedged entry
    expect(engine.evaluate({ ...base, owner: rawAddr, nowTs: nowTs + 61 }).allow).toBe(true);
    expect(engine.evaluate({ ...base, oracleAgeSec: Number.NaN, nowTs: nowTs + 100 }).reasons).toContain(
      'ERR_ORACLE_STALE'
    );
    expect(engine.evaluate({ ...base, oracleAgeSec: -1, nowTs: nowTs + 100 }).reasons).toContain(
      'ERR_ORACLE_STALE'
    );
    expect(engine.evaluate({ ...base, gasCostUsdWad: -1n, nowTs: nowTs + 100 }).reasons).toContain(
      'ERR_UNPROFITABLE'
    );
  });

  it('validates PQ-TLS 1.3 configs (AEGIS-H6) and TMA XSS/CSP hardening (AEGIS-M10)', () => {
    const caddy = fs.readFileSync(
      path.resolve(__dirname, '../deploy/caddy-pq-tls.Caddyfile'),
      'utf8'
    );
    expect(caddy).toContain('curves x25519mlkem768 x25519');
    expect(caddy).not.toMatch(/^\s*ciphers\s+/m);
    expect(caddy).not.toContain('mlkem1024');
    expect(caddy).toContain('Content-Security-Policy');

    const nginx = fs.readFileSync(
      path.resolve(__dirname, '../deploy/nginx-pq-tls.conf'),
      'utf8'
    );
    expect(nginx).toContain('ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519;');
    expect(nginx).not.toContain('ML-KEM-1024');
    expect(nginx).not.toContain('ssl_conf_command Groups');
    expect(nginx).toContain('location ~ ^/(health|markets|alerts)$');
    expect(nginx).toContain('Content-Security-Policy');

    const tmaHtml = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/index.html'),
      'utf8'
    );
    expect(tmaHtml).toContain('http-equiv="Content-Security-Policy"');

    const tmaMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/main.ts'),
      'utf8'
    );
    expect(tmaMain).not.toContain('innerHTML');

    expect(escapeHtml('<script>"x\'&')).toBe('&lt;script&gt;&quot;x&#39;&amp;');
    expect(sanitizeAmountInput('12.34"><img src=x>')).toBe('12.34');
    expect(parseMarketPatch({ marketId: 0, name: 123 })).toBeNull();
    expect(
      parseMarketPatch({
        marketId: 0,
        name: 'TON/USDT',
        colSymbol: 'TON',
        loanSymbol: 'USDT',
        lltvPct: Number.NaN,
        utilizationPct: 50,
        cbUtilizationPct: 10,
        quarantinedCount: 0,
        oracleAgeSec: 5,
      })
    ).toBeNull();
  });
});

jest.setTimeout(30000);

// ============================================================
// Production Runtime: TON RPC bridge + BOC builders
// ============================================================

describe('TON RPC bridge & deterministic BOC builders', () => {
  const nowTs = 1_766_260_000;
  const addrPool = new Address(0, Buffer.from('11'.repeat(32), 'hex'));
  const addrUser = new Address(0, Buffer.from('22'.repeat(32), 'hex'));
  const addrOracle = new Address(0, Buffer.from('33'.repeat(32), 'hex'));
  const addrGuardian = new Address(0, Buffer.from('44'.repeat(32), 'hex'));

  const intItem = (v: bigint | number): TupleItem => ({
    type: 'int',
    value: BigInt(v),
  });
  const boolItem = (v: boolean): TupleItem => intItem(v ? -1 : 0);
  const addrItem = (addr: Address): TupleItem => ({
    type: 'slice',
    cell: beginCell().storeAddress(addr).endCell(),
  });
  const hexBig = (byte: string): bigint => BigInt('0x' + byte.repeat(32));

  function fakeTransport(
    responses: Record<string, TupleItem[]>,
    opts: { exitCode?: number } = {}
  ): {
    transport: TonRpcTransport;
    calls: Array<{ address: Address | string; method: string; stack: TupleItem[] }>;
    sentBocs: Array<Buffer | string>;
  } {
    const calls: Array<{ address: Address | string; method: string; stack: TupleItem[] }> = [];
    const sentBocs: Array<Buffer | string> = [];
    const transport: TonRpcTransport = {
      async runGetMethod(address, method, stack = []) {
        calls.push({ address, method, stack });
        const items = responses[method];
        if (!items) throw new Error(`unexpected method ${method}`);
        return { exitCode: opts.exitCode ?? 0, stack: new TupleReader(items) };
      },
      async sendBoc(boc) {
        sentBocs.push(boc);
        return { accepted: true, hash: 'boc-hash' };
      },
    };
    return { transport, calls, sentBocs };
  }

  it('decodes all 9 typed getters with exact stack layouts and addresses', async () => {
    const root = hexBig('ab');
    const ownerHash = hexBig('cd');
    const backupHash = hexBig('ef');
    const responses: Record<string, TupleItem[]> = {
      getPoolState: [
        intItem(2),
        boolItem(true),
        boolItem(false),
        intItem(1000n),
        intItem(2000n),
        intItem(300n),
        intItem(400n),
        intItem(50n),
        intItem(0n),
        intItem(500n),
        intItem(600n),
        intItem(70n),
        intItem(80n),
      ],
      getOracleState: [intItem(42n), intItem(1766259995), intItem(root)],
      getIrmState: [
        intItem(1766259000),
        intItem(50_000_000_000_000_000n),
        intItem(100_000_000_000_000_000n),
        intItem(800_000_000_000_000_000n),
      ],
      getCircuitBreakerState: [
        intItem(123n),
        intItem(456n),
        intItem(1766259100),
        intItem(150_000_000_000_000_000n),
        intItem(3600),
        intItem(500_000_000_000_000_000n),
      ],
      getEscrowCounts: [intItem(1), intItem(2), intItem(3), intItem(4), intItem(5)],
      getPositionState: [
        boolItem(true),
        addrItem(addrPool),
        intItem(ownerHash),
        intItem(10n),
        intItem(20n),
        intItem(30n),
        intItem(40n),
        intItem(50n),
        intItem(77n),
        intItem(3),
        intItem(1766260000),
      ],
      getPqState: [
        intItem(root),
        intItem(ownerHash),
        intItem(12),
        intItem(-239),
        intItem(backupHash),
        intItem(14),
        intItem(0xffffn),
        intItem(3),
        intItem(1n),
        intItem(0),
        intItem(0n),
        intItem(0),
        intItem(0n),
      ],
      getEpochState: [intItem(42n), intItem(1766259995), intItem(root), intItem(2), intItem(3)],
      getGovState: [intItem(2), intItem(4), intItem(86400), intItem(9n)],
    };
    const { transport, calls, sentBocs } = fakeTransport(responses);
    const rpc = new AegisTonRpc({
      transport,
      poolAddress: addrPool,
      oracleEpochAddress: addrOracle,
      guardianTimelockAddress: addrGuardian,
    });

    expect(await rpc.getPoolState()).toEqual({
      marketId: 2,
      paused: true,
      haltedInsolvent: false,
      sTotal: 1000n,
      sShares: 2000n,
      bTotal: 300n,
      bShares: 400n,
      rReserve: 50n,
      badDebtSocialized: 0n,
      cTotal: 500n,
      cShares: 600n,
      accountedLExtra: 70n,
      accountedCExtra: 80n,
    });
    expect(await rpc.getOracleState()).toEqual({
      epochId: 42n,
      epochTs: 1766259995,
      epochPriceRoot: root,
    });
    expect(await rpc.getIrmState()).toEqual({
      lastAccrualTs: 1766259000,
      rStarWad: 50_000_000_000_000_000n,
      reserveFactorWad: 100_000_000_000_000_000n,
      utilizationWad: 800_000_000_000_000_000n,
    });
    expect(await rpc.getCircuitBreakerState()).toEqual({
      outflowEwma: 123n,
      tvlRefEma: 456n,
      lastCbTs: 1766259100,
      cbGammaWad: 150_000_000_000_000_000n,
      cbWindowSec: 3600,
      cbBetaInWad: 500_000_000_000_000_000n,
    });
    expect(await rpc.getEscrowCounts()).toEqual({
      escrowIn: 1,
      escrowOut: 2,
      escrowLiq: 3,
      quarantine: 4,
      processed: 5,
    });
    const pos = await rpc.getPositionState(addrUser);
    expect(pos.initialized).toBe(true);
    expect(pos.poolAddr.equals(addrPool)).toBe(true);
    expect(pos.ownerHash).toBe(ownerHash);
    expect(pos.supShares).toBe(10n);
    expect(pos.colShares).toBe(20n);
    expect(pos.debtShares).toBe(30n);
    expect(pos.pendingWdCol).toBe(40n);
    expect(pos.pendingWdSup).toBe(50n);
    expect(pos.activeOpId).toBe(77n);
    expect(pos.activeOpKind).toBe(3);
    expect(pos.activeOpDeadline).toBe(1766260000);

    const pq = await rpc.getPqState(addrUser);
    expect(pq).toEqual({
      xmssRoot: root,
      pkSeed: ownerHash,
      xmssHeight: 12,
      networkId: -239,
      tep911BackupHash: backupHash,
      slots: [
        { nextLeaf: 14, bitmap: 0xffffn },
        { nextLeaf: 3, bitmap: 1n },
        { nextLeaf: 0, bitmap: 0n },
        { nextLeaf: 0, bitmap: 0n },
      ],
    });
    expect(await rpc.getEpochState()).toEqual({
      epochId: 42n,
      epochTs: 1766259995,
      epochPriceRoot: root,
      threshold: 2,
      signerCount: 3,
    });
    expect(await rpc.getGovState()).toEqual({
      threshold: 2,
      signerCount: 4,
      delaySec: 86400,
      nextTxId: 9n,
    });

    // Verify routing to the right contract addresses and method names
    const byMethod = new Map(calls.map((c) => [c.method, c.address]));
    expect(byMethod.get('getPoolState')).toBe(addrPool);
    expect(byMethod.get('getOracleState')).toBe(addrPool);
    expect(byMethod.get('getIrmState')).toBe(addrPool);
    expect(byMethod.get('getCircuitBreakerState')).toBe(addrPool);
    expect(byMethod.get('getEscrowCounts')).toBe(addrPool);
    expect(byMethod.get('getPositionState')).toBe(addrUser);
    expect(byMethod.get('getPqState')).toBe(addrUser);
    expect(byMethod.get('getEpochState')).toBe(addrOracle);
    expect(byMethod.get('getGovState')).toBe(addrGuardian);

    // Direct decoders accept raw TupleItem[] stack as well
    expect(decodePoolState(responses.getPoolState!).marketId).toBe(2);
    expect(decodeOracleState(responses.getOracleState!).epochId).toBe(42n);
    expect(decodeIrmState(responses.getIrmState!).lastAccrualTs).toBe(1766259000);
    expect(decodeCircuitBreakerState(responses.getCircuitBreakerState!).cbWindowSec).toBe(3600);
    expect(decodeEscrowCounts(responses.getEscrowCounts!).quarantine).toBe(4);
    expect(decodePositionState(responses.getPositionState!).activeOpKind).toBe(3);
    expect(decodePqState(responses.getPqState!).slots[0].nextLeaf).toBe(14);
    expect(decodeEpochState(responses.getEpochState!).signerCount).toBe(3);
    expect(decodeGovState(responses.getGovState!).nextTxId).toBe(9n);

    const sent = await rpc.sendCell(beginCell().endCell());
    expect(sent).toEqual({ accepted: true, hash: 'boc-hash' });
    expect(sentBocs).toHaveLength(1);
  });

  it('rejects non-zero get-method exit codes and missing contract addresses', async () => {
    const failing = fakeTransport(
      { getPoolState: [], getPositionState: [] },
      { exitCode: 11 }
    );
    const rpc = new AegisTonRpc({
      transport: failing.transport,
      poolAddress: addrPool,
    });
    await expect(rpc.getPoolState()).rejects.toBeInstanceOf(TonRpcError);
    await expect(rpc.getPoolState()).rejects.toThrow(/exit code 11/);
    await expect(rpc.getEpochState()).rejects.toThrow(/oracleEpoch address is not configured/);
    await expect(rpc.getGovState()).rejects.toThrow(/guardianTimelock address is not configured/);
    await expect(rpc.getPositionState(addrUser)).rejects.toBeInstanceOf(TonRpcError);
  });

  const dummySig = (leafIdx: number, counter = 7): WotsSignature => ({
    leafIdx,
    validUntil: 1_766_260_500,
    counter,
    chains: Array.from({ length: 136 }, (_, i) => Buffer.alloc(32, i & 0xff)),
    authPath: [Buffer.alloc(32, 0xaa), Buffer.alloc(32, 0xbb)],
  });

  it('packs WOTS signature cells, quorum lists and address lists exactly', () => {
    const sig = dummySig(5, 7);
    const sigCell = packWotsSignatureCell(sig);
    const ss = sigCell.beginParse();
    expect(ss.loadUint(32)).toBe(7);
    const chainRoot = ss.loadRef().beginParse();
    expect(chainRoot.remainingBits).toBe(3 * 256);
    expect(chainRoot.remainingRefs).toBe(1);
    const authRoot = ss.loadRef().beginParse();
    expect(authRoot.remainingBits).toBe(2 * 256);
    expect(authRoot.remainingRefs).toBe(0);
    expect(ss.remainingBits).toBe(0);
    expect(ss.remainingRefs).toBe(0);

    const sigList = packQuorumSigListCell([
      { signerId: 1, signature: dummySig(5) },
      { signerId: 2, signature: dummySig(6) },
    ]);
    const e1 = sigList.beginParse();
    expect(e1.loadUint(8)).toBe(1);
    expect(e1.loadUint(32)).toBe(5);
    expect(e1.loadUint(32)).toBe(1_766_260_500);
    const e1Sig = e1.loadRef();
    expect(e1Sig.equals(packWotsSignatureCell(dummySig(5)))).toBe(true);
    const e2 = e1.loadRef().beginParse();
    expect(e2.loadUint(8)).toBe(2);
    expect(e2.loadUint(32)).toBe(6);
    expect(e2.loadUint(32)).toBe(1_766_260_500);
    expect(e2.loadRef().equals(packWotsSignatureCell(dummySig(6)))).toBe(true);
    expect(e2.remainingRefs).toBe(0);

    const list = packAddressListCell([addrPool, addrUser]);
    const a1 = list.beginParse();
    expect(a1.loadAddress().equals(addrPool)).toBe(true);
    const a2 = a1.loadRef().beginParse();
    expect(a2.loadAddress().equals(addrUser)).toBe(true);
    expect(a2.remainingRefs).toBe(0);

    expect(() => packQuorumSigListCell([])).toThrow(/non-empty/);
    expect(() => packAddressListCell([])).toThrow(/non-empty/);
    expect(() => packWotsSignatureCell({ ...sig, chains: sig.chains.slice(1) })).toThrow(/136/);
    expect(() => packWotsSignatureCell({ ...sig, authPath: [] })).toThrow(/authPath/);
  });

  it('builds post-fix OP_ORACLE_UPDATE_EPOCH bodies with inline pools and exact payload hashes', () => {
    const root = Buffer.from('ab'.repeat(32), 'hex');
    const sigs = [
      { signerId: 1, signature: dummySig(5) },
      { signerId: 2, signature: dummySig(6) },
    ];
    const inlinePools = [addrPool, addrUser];
    const built = buildOracleUpdateEpoch({
      opId: 99n,
      newEpoch: 42n,
      epochTs: nowTs,
      epochPriceRoot: root,
      sigs,
      inlinePools,
    });
    expect(built.hasInlinePools).toBe(true);
    expect(built.inlinePoolCell).not.toBeNull();
    expect(built.inlinePoolCellHash!.equals(built.inlinePoolCell!.hash())).toBe(true);

    const s = built.body.beginParse();
    expect(s.loadUint(32)).toBe(0xae400001);
    expect(s.loadUintBig(64)).toBe(99n);
    expect(s.loadUintBig(64)).toBe(42n);
    expect(s.loadUint(32)).toBe(nowTs);
    expect(s.loadUintBig(256)).toBe(BigInt('0x' + 'ab'.repeat(32)));
    expect(s.loadUint(8)).toBe(2);
    expect(s.loadBoolean()).toBe(true);
    const sigList = s.loadRef().beginParse();
    expect(sigList.loadUint(8)).toBe(1);
    const inlineSlice = s.loadRef().beginParse();
    expect(inlineSlice.loadAddress().equals(addrPool)).toBe(true);
    const inlineSlice2 = inlineSlice.loadRef().beginParse();
    expect(inlineSlice2.loadAddress().equals(addrUser)).toBe(true);
    expect(inlineSlice2.remainingRefs).toBe(0);
    expect(s.remainingBits).toBe(0);
    expect(s.remainingRefs).toBe(0);

    // Independent hash reconstruction (DOM_ORACLE || epochId || epochTs || root || hash(inlineCell))
    const h = createHash('sha256');
    const eb = Buffer.alloc(8);
    eb.writeBigUInt64BE(42n, 0);
    const tb = Buffer.alloc(4);
    tb.writeUInt32BE(nowTs, 0);
    h.update(Buffer.from('AEGISORC', 'ascii')).update(eb).update(tb).update(root);
    h.update(built.inlinePoolCell!.hash());
    const expectedInlineHash = h.digest();
    expect(built.payloadHash.equals(expectedInlineHash)).toBe(true);
    expect(
      computeOracleEpochPayloadHashWithInlinePools(42n, nowTs, root, inlinePools).equals(
        expectedInlineHash
      )
    ).toBe(true);
    expect(built.payloadHash.equals(computeOracleEpochPayloadHash(42n, nowTs, root))).toBe(false);

    // No-inline layout hashes only DOM_ORACLE || epochId || epochTs || root
    const noInline = buildOracleUpdateEpoch({
      opId: 99n,
      newEpoch: 42n,
      epochTs: nowTs,
      epochPriceRoot: root,
      sigs,
    });
    expect(noInline.hasInlinePools).toBe(false);
    expect(noInline.inlinePoolCell).toBeNull();
    expect(noInline.inlinePoolCellHash).toBeNull();
    const expectedBaseHash = createHash('sha256')
      .update(Buffer.from('AEGISORC', 'ascii'))
      .update(eb)
      .update(tb)
      .update(root)
      .digest();
    expect(noInline.payloadHash.equals(expectedBaseHash)).toBe(true);
    const top = noInline.body.beginParse();
    // skip header, root, sigCount, hasInline(bit) then read sig ref
    top.skip(32 + 64 + 64 + 32 + 256 + 8 + 1);
    const sigRef = top.loadRef();
    expect(sigRef.equals(packQuorumSigListCell(sigs))).toBe(true);
    expect(top.remainingRefs).toBe(0);

    // Deterministic BOC/cell hash across repeated builds
    const builtAgain = buildOracleUpdateEpochBody({
      opId: 99n,
      newEpoch: 42n,
      epochTs: nowTs,
      epochPriceRoot: root,
      sigs,
      inlinePools,
    });
    expect(builtAgain.hash().equals(built.body.hash())).toBe(true);

    // Timestamp bounds mirroring H2 fix
    expect(() =>
      assertOracleEpochTimestampBounds({ epochTs: nowTs, nowTs, prevEpochTs: nowTs - 1 })
    ).not.toThrow();
    expect(() =>
      assertOracleEpochTimestampBounds({ epochTs: nowTs - 2, nowTs, prevEpochTs: nowTs - 1 })
    ).toThrow(/older/);
    expect(() =>
      assertOracleEpochTimestampBounds({ epochTs: nowTs + 6, nowTs, prevEpochTs: nowTs })
    ).toThrow(/future/);
    expect(() =>
      assertOracleEpochTimestampBounds({ epochTs: nowTs + 5, nowTs, prevEpochTs: nowTs })
    ).not.toThrow();

    // Builder range validation
    expect(() =>
      buildOracleUpdateEpoch({
        opId: 1n,
        newEpoch: 1n,
        epochTs: -1,
        epochPriceRoot: root,
        sigs,
      })
    ).toThrow(/epochTs/);
    expect(() =>
      buildOracleUpdateEpoch({
        opId: 1n,
        newEpoch: 1n,
        epochTs: 2 ** 32,
        epochPriceRoot: root,
        sigs,
      })
    ).toThrow(/epochTs/);
    expect(() =>
      buildOracleUpdateEpoch({
        opId: 1n,
        newEpoch: 1n,
        epochTs: 100,
        epochPriceRoot: Buffer.alloc(31),
        sigs,
      })
    ).toThrow(/32-byte/);
    expect(() =>
      buildOracleUpdateEpoch({
        opId: 1n,
        newEpoch: 1n,
        epochTs: 100,
        epochPriceRoot: root,
        sigs: [],
      })
    ).toThrow(/quorum signature/);
    expect(() =>
      buildOracleUpdateEpoch({
        opId: 1n,
        newEpoch: 1n,
        epochTs: 100,
        epochPriceRoot: root,
        sigs,
        inlinePools: Array.from({ length: 33 }, () => addrPool),
      })
    ).toThrow(/max 32/);
  });

  it('builds exact SUBOP_LIQUIDATE forward payloads and oracle dual proof cells', () => {
    const colProof = {
      feedId: 0,
      priceWad: 5n * WAD,
      sigmaWad: 10_000_000_000_000_000n,
      sampleTs: nowTs - 1,
      steps: [
        { isRight: true, sibling: Buffer.alloc(32, 0xaa) },
        { isRight: false, sibling: Buffer.alloc(32, 0xbb) },
      ],
    };
    const loanProof = {
      feedId: 1,
      priceWad: WAD,
      sigmaWad: 1_000_000_000_000_000n,
      sampleTs: nowTs - 2,
      steps: [{ isRight: true, sibling: Buffer.alloc(32, 0xcc) }],
    };
    const proofCell = packOracleProofCell(colProof);
    const ps = proofCell.beginParse();
    expect(ps.loadUint(16)).toBe(0);
    expect(ps.loadUintBig(128)).toBe(5n * WAD);
    expect(ps.loadUintBig(128)).toBe(10_000_000_000_000_000n);
    expect(ps.loadUint(32)).toBe(nowTs - 1);
    expect(ps.loadUint(8)).toBe(2);
    const path = ps.loadRef().beginParse();
    expect(path.loadUint(8)).toBe(2);
    expect(path.loadBoolean()).toBe(true);
    expect(path.loadUintBig(256)).toBe(BigInt('0x' + 'aa'.repeat(32)));
    expect(path.loadBoolean()).toBe(false);
    expect(path.loadUintBig(256)).toBe(BigInt('0x' + 'bb'.repeat(32)));

    const dual = packDualOracleProofCell(colProof, loanProof);
    const ds = dual.beginParse();
    const colRef = ds.loadRef();
    const loanRef = ds.loadRef();
    expect(colRef.equals(proofCell)).toBe(true);
    expect(loanRef.equals(packOracleProofCell(loanProof))).toBe(true);

    const payload = buildLiquidateForwardPayload({
      opId: 123456789n,
      targetOwner: addrUser,
      minSeize: 1_000_000n,
      oracleDualProof: dual,
    });
    const s = payload.beginParse();
    expect(s.loadUint(8)).toBe(0x04);
    expect(s.loadUintBig(64)).toBe(123456789n);
    expect(s.loadAddress().equals(addrUser)).toBe(true);
    expect(s.loadCoins()).toBe(1_000_000n);
    expect(s.loadRef().equals(dual)).toBe(true);
    expect(s.remainingBits).toBe(0);
    expect(s.remainingRefs).toBe(0);

    const again = buildLiquidateForwardPayload({
      opId: 123456789n,
      targetOwner: addrUser,
      minSeize: 1_000_000n,
      oracleDualProof: dual,
    });
    expect(again.hash().equals(payload.hash())).toBe(true);

    expect(() =>
      buildLiquidateForwardPayload({
        opId: -1n,
        targetOwner: addrUser,
        minSeize: 1n,
        oracleDualProof: dual,
      })
    ).toThrow(/opId/);
    expect(() =>
      buildLiquidateForwardPayload({
        opId: 1n,
        targetOwner: addrUser,
        minSeize: 1n << 121n,
        oracleDualProof: dual,
      })
    ).toThrow(/minSeize/);
    expect(() =>
      packOracleProofCell({
        ...colProof,
        steps: Array.from({ length: 17 }, () => ({
          isRight: true,
          sibling: Buffer.alloc(32),
        })),
      })
    ).toThrow(/16 steps/);
  });

  it('exposes a @ton/ton client transport factory without network I/O at import', () => {
    expect(typeof createTonClientTransport).toBe('function');
  });
});

// ============================================================
// Live oracle price feed adapters
// ============================================================

describe('Live Oracle Price Feed Adapters', () => {
  const nowTs = 1_766_260_000;

  interface FetchCall {
    url: string;
    init?: { method?: string; headers?: Record<string, string>; signal?: AbortSignal };
  }
  function jsonFetch(
    body: unknown,
    opts: { ok?: boolean; status?: number; rawText?: string } = {}
  ): { fetchFn: FetchLike; calls: FetchCall[] } {
    const calls: FetchCall[] = [];
    const text = opts.rawText !== undefined ? opts.rawText : JSON.stringify(body);
    const fetchFn: FetchLike = async (url, init) => {
      calls.push({ url, init });
      return {
        ok: opts.ok ?? true,
        status: opts.status ?? (opts.ok === false ? 500 : 200),
        text: async () => text,
      };
    };
    return { fetchFn, calls };
  }

  const pythId = DEFAULT_PYTH_PRICE_IDS.TON_USD;
  const pythBody = (overrides: Record<string, unknown> = {}) => ({
    parsed: [
      {
        id: pythId.slice(2),
        price: {
          price: '525000000',
          conf: '100000',
          expo: -8,
          publish_time: nowTs - 2,
          ...overrides,
        },
      },
    ],
  });

  it('fetches and validates Pyth Hermes quotes, auth headers, timeout and malformed payloads', async () => {
    const { fetchFn, calls } = jsonFetch(pythBody());
    const adapter = createPythHermesAdapter({
      sourceId: 'pyth-test',
      priceId: pythId,
      fetchFn,
      nowTs,
      apiKey: 'pyth-test-key',
    });
    const quote = await adapter.fetchQuote();
    expect(quote).toEqual({
      sourceId: 'pyth-test',
      priceWad: 5_250_000_000_000_000_000n,
      sigmaWad: 1_000_000_000_000_000n,
      sampleTs: nowTs - 2,
    });
    expect(calls[0].url).toContain('/v2/updates/price/latest?ids[]=');
    expect(calls[0].url).toContain(encodeURIComponent(pythId));
    expect(calls[0].init?.headers?.Authorization).toBe('Bearer pyth-test-key');

    const rejects = async (
      body: unknown,
      pattern: RegExp,
      opts?: { rawText?: string; ok?: boolean; status?: number }
    ) => {
      const m = jsonFetch(body, opts);
      const a = createPythHermesAdapter({ priceId: pythId, fetchFn: m.fetchFn, nowTs });
      await expect(a.fetchQuote()).rejects.toThrow(pattern);
    };
    await rejects(null, /Malformed JSON/, { rawText: '{bad' });
    await rejects({ parsed: [] }, /missing parsed/);
    await rejects({ parsed: [{ id: pythId.slice(2), price: {} }] }, /invalid integer price/);
    await rejects(pythBody({ price: 'NaN' }), /invalid integer price/);
    await rejects(pythBody({ price: '-5' }), /positive/);
    await rejects(pythBody({ price: '0' }), /positive/);
    await rejects(pythBody({ conf: '-1' }), /invalid confidence/);
    await rejects(pythBody({ expo: 1.5 }), /exponent must be an integer/);
    await rejects(pythBody({ publish_time: nowTs - 120 }), /stale/);
    await rejects(pythBody({ publish_time: nowTs + 30 }), /future/);
    await rejects(null, /HTTP status 500/, { ok: false, status: 500 });

    const failingFetch: FetchLike = async () => {
      throw new Error('network down');
    };
    await expect(
      createPythHermesAdapter({ priceId: pythId, fetchFn: failingFetch, nowTs }).fetchQuote()
    ).rejects.toThrow(/Feed request failed/);

    const abortingFetch: FetchLike = (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      });
    const timed = createPythHermesAdapter({
      priceId: pythId,
      fetchFn: abortingFetch,
      nowTs,
      timeoutMs: 15,
    });
    await expect(timed.fetchQuote()).rejects.toThrow(/timed out/);
  });

  it('fetches and validates Binance and OKX tickers', async () => {
    const binanceMock = jsonFetch({
      symbol: 'TONUSDT',
      lastPrice: '1.60078460',
      closeTime: (nowTs - 3) * 1000,
    });
    const binance = createBinanceAdapter({
      sourceId: 'binance-test',
      symbol: 'TONUSDT',
      fetchFn: binanceMock.fetchFn,
      nowTs,
    });
    expect(await binance.fetchQuote()).toEqual({
      sourceId: 'binance-test',
      priceWad: 1_600_784_600_000_000_000n,
      sigmaWad: 0n,
      sampleTs: nowTs - 3,
    });
    expect(binanceMock.calls[0].url).toBe(
      'https://api.binance.com/api/v3/ticker/24hr?symbol=TONUSDT'
    );

    const binanceReject = async (body: unknown, pattern: RegExp, rawText?: string) => {
      const m = jsonFetch(body, rawText ? { rawText } : {});
      const a = createBinanceAdapter({ symbol: 'TONUSDT', fetchFn: m.fetchFn, nowTs });
      await expect(a.fetchQuote()).rejects.toThrow(pattern);
    };
    await binanceReject(null, /Malformed JSON/, '{bad');
    await binanceReject({ symbol: 'BTCUSDT', lastPrice: '1', closeTime: nowTs * 1000 }, /symbol mismatch/);
    await binanceReject({ symbol: 'TONUSDT', lastPrice: '-1', closeTime: nowTs * 1000 }, /malformed/);
    await binanceReject({ symbol: 'TONUSDT', lastPrice: 'NaN', closeTime: nowTs * 1000 }, /malformed/);
    await binanceReject(
      { symbol: 'TONUSDT', lastPrice: '5.0', closeTime: (nowTs - 180) * 1000 },
      /stale/
    );
    await binanceReject(
      { symbol: 'TONUSDT', lastPrice: '5.0', closeTime: (nowTs + 60) * 1000 },
      /future/
    );
    await expect(
      createBinanceAdapter({
        symbol: 'TONUSDT',
        fetchFn: jsonFetch({ symbol: 'TONUSDT', lastPrice: '5', closeTime: nowTs }, { ok: false }).fetchFn,
        nowTs,
      }).fetchQuote()
    ).rejects.toThrow(/HTTP status 500/);

    const okxMock = jsonFetch({
      code: '0',
      data: [{ instId: 'TON-USDT', last: '5.1234', ts: String((nowTs - 4) * 1000) }],
    });
    const okx = createOkxAdapter({
      sourceId: 'okx-test',
      instId: 'TON-USDT',
      fetchFn: okxMock.fetchFn,
      nowTs,
    });
    expect(await okx.fetchQuote()).toEqual({
      sourceId: 'okx-test',
      priceWad: 5_123_400_000_000_000_000n,
      sigmaWad: 0n,
      sampleTs: nowTs - 4,
    });
    expect(okxMock.calls[0].url).toBe(
      'https://www.okx.com/api/v5/market/ticker?instId=TON-USDT'
    );

    const okxReject = async (body: unknown, pattern: RegExp, rawText?: string) => {
      const m = jsonFetch(body, rawText ? { rawText } : {});
      const a = createOkxAdapter({ instId: 'TON-USDT', fetchFn: m.fetchFn, nowTs });
      await expect(a.fetchQuote()).rejects.toThrow(pattern);
    };
    await okxReject(null, /Malformed JSON/, 'not-json');
    await okxReject({ code: '51001', data: [] }, /error code 51001/);
    await okxReject({ code: '0', data: [] }, /empty data/);
    await okxReject({ code: '0', data: [{ instId: 'BTC-USDT', last: '1', ts: nowTs * 1000 }] }, /not found/);
    await okxReject(
      { code: '0', data: [{ instId: 'TON-USDT', last: '-1', ts: nowTs * 1000 }] },
      /malformed/
    );
    await okxReject(
      { code: '0', data: [{ instId: 'TON-USDT', last: '5', ts: (nowTs - 300) * 1000 }] },
      /stale/
    );
  });

  it('fetches STON.fi and DeDust pool spot prices with reserve/timestamp validation', async () => {
    const baseAsset = 'EQ_TON_ASSET_PLACEHOLDER';
    const quoteAsset = 'EQ_USDT_ASSET_PLACEHOLDER';
    const stonPool = (overrides: Record<string, unknown> = {}) => ({
      address: 'EQ_STON_POOL',
      is_locked: false,
      deprecated: false,
      token0_address: baseAsset,
      token1_address: quoteAsset,
      reserve0: '1000000000000',
      reserve1: '5000000000',
      ...overrides,
    });
    const stonMock = jsonFetch({ pool_list: [stonPool()] });
    const ston = createStonFiSpotAdapter({
      sourceId: 'stonfi-test',
      baseAsset,
      quoteAsset,
      baseDecimals: 9,
      quoteDecimals: 6,
      fetchFn: stonMock.fetchFn,
      nowTs,
    });
    expect(await ston.fetchQuote()).toEqual({
      sourceId: 'stonfi-test',
      priceWad: 5n * WAD,
      sigmaWad: 0n,
      sampleTs: nowTs,
    });
    expect(stonMock.calls[0].url).toContain('/v1/pools/by_market/');

    // Swapped token order still yields the same base/quote price
    const swappedMock = jsonFetch({
      pool_list: [
        stonPool({
          token0_address: quoteAsset,
          token1_address: baseAsset,
          reserve0: '5000000000',
          reserve1: '1000000000000',
        }),
      ],
    });
    const swapped = createStonFiSpotAdapter({
      baseAsset,
      quoteAsset,
      baseDecimals: 9,
      quoteDecimals: 6,
      fetchFn: swappedMock.fetchFn,
      nowTs,
    });
    expect((await swapped.fetchQuote()).priceWad).toBe(5n * WAD);

    const stonReject = async (body: unknown, pattern: RegExp, rawText?: string) => {
      const m = jsonFetch(body, rawText ? { rawText } : {});
      const a = createStonFiSpotAdapter({
        baseAsset,
        quoteAsset,
        baseDecimals: 9,
        quoteDecimals: 6,
        fetchFn: m.fetchFn,
        nowTs,
      });
      await expect(a.fetchQuote()).rejects.toThrow(pattern);
    };
    await stonReject(null, /Malformed JSON/, '{bad');
    await stonReject({ pool_list: [] }, /no matching STON\.fi pool/);
    await stonReject({ pool_list: [stonPool({ updatedAt: nowTs - 300 })] }, /stale/);
    await stonReject({ pool_list: [stonPool({ reserve0: '0' })] }, /zero\/negative reserves/);

    const dedustQuoteAsset = 'EQ_DEDUST_USDT';
    const dedustPool = (overrides: Record<string, unknown> = {}) => ({
      address: 'EQ_DEDUST_POOL',
      assets: [
        { type: 'native', metadata: { decimals: 9 } },
        { type: 'jetton', address: dedustQuoteAsset, metadata: { decimals: 6 } },
      ],
      reserves: ['2000000000000', '3000000000'],
      ...overrides,
    });
    const dedustMock = jsonFetch([dedustPool()]);
    const dedust = createDeDustSpotAdapter({
      sourceId: 'dedust-test',
      baseAsset: { type: 'native' },
      quoteAsset: { type: 'jetton', address: dedustQuoteAsset },
      baseDecimals: 9,
      quoteDecimals: 6,
      poolAddress: 'EQ_DEDUST_POOL',
      fetchFn: dedustMock.fetchFn,
      nowTs,
    });
    expect(await dedust.fetchQuote()).toEqual({
      sourceId: 'dedust-test',
      priceWad: 1_500_000_000_000_000_000n,
      sigmaWad: 0n,
      sampleTs: nowTs,
    });

    const dedustReject = async (body: unknown, pattern: RegExp) => {
      const a = createDeDustSpotAdapter({
        baseAsset: { type: 'native' },
        quoteAsset: { type: 'jetton', address: dedustQuoteAsset },
        baseDecimals: 9,
        quoteDecimals: 6,
        poolAddress: 'EQ_DEDUST_POOL',
        fetchFn: jsonFetch(body).fetchFn,
        nowTs,
      });
      await expect(a.fetchQuote()).rejects.toThrow(pattern);
    };
    await dedustReject([], /no matching DeDust pool/);
    await dedustReject([dedustPool({ timestamp: nowTs - 600 })], /stale/);
    await dedustReject([dedustPool({ reserves: ['0', '3000000000'] })], /zero\/negative reserves/);
    await dedustReject([dedustPool({ reserves: ['bad', '1'] })], /malformed unsigned integer/);
  });

  it('fetches Tonstakers tsTON/TON rate and rejects malformed values', async () => {
    const body = (overrides: Record<string, unknown> = {}) => ({
      status: 0,
      data: {
        staking_data: { tsTONPrice: 1.192452048, ...overrides },
        fetched_at: { staking_data: nowTs - 6 },
      },
    });
    const mock = jsonFetch(body());
    const adapter = createTonstakersAdapter({
      sourceId: 'tonstakers-test',
      fetchFn: mock.fetchFn,
      nowTs,
    });
    expect(await adapter.fetchQuote()).toEqual({
      sourceId: 'tonstakers-test',
      priceWad: 1_192_452_048_000_000_000n,
      sigmaWad: 0n,
      sampleTs: nowTs - 6,
    });
    expect(mock.calls[0].url).toBe(
      'https://api.tonstakers.com/cache/v1/blockchain/staking'
    );

    const rejects = async (b: unknown, pattern: RegExp, rawText?: string) => {
      const m = jsonFetch(b, rawText ? { rawText } : {});
      await expect(
        createTonstakersAdapter({ fetchFn: m.fetchFn, nowTs }).fetchQuote()
      ).rejects.toThrow(pattern);
    };
    await rejects(null, /Malformed JSON/, '{oops');
    await rejects({ status: 1, data: {} }, /non-zero Tonstakers status/);
    await rejects(body({ tsTONPrice: 0 }), /strictly positive/);
    await rejects(body({ tsTONPrice: '-1' }), /malformed/);
    await rejects(body({ tsTONPrice: null }), /expected decimal/);
    await rejects(
      {
        status: 0,
        data: {
          staking_data: { tsTONPrice: 1.2 },
          fetched_at: { staking_data: nowTs - 300 },
        },
      },
      /stale/
    );
    expect(() => parsePositiveDecimalToWad(Number.NaN, 'x')).toThrow(/non-finite/);
    expect(() => parsePositiveDecimalToWad(Number.POSITIVE_INFINITY, 'x')).toThrow(/non-finite/);
    expect(() => parsePositiveDecimalToWad(0, 'x')).toThrow(/strictly positive/);
    expect(() => parsePositiveDecimalToWad('-1', 'x')).toThrow(/malformed/);
    expect(() => parsePositiveDecimalToWad('1e3', 'x')).toThrow(/malformed/);
  });

  it('composes product feeds and integrates with aggregator Byzantine rejection', async () => {
    const mk = (sourceId: string, priceWad: bigint, sigmaWad: bigint, sampleTs: number): PriceSourceAdapter => ({
      sourceId,
      fetchQuote: async () => ({ sourceId, priceWad, sigmaWad, sampleTs }),
    });
    const product = createProductPriceAdapter({
      sourceId: 'tston-usd',
      first: mk('rate', 1_200_000_000_000_000_000n, 10_000_000_000_000_000n, nowTs - 2),
      second: mk('ton-usd', 5_000_000_000_000_000_000n, 100_000_000_000_000_000n, nowTs - 5),
      nowTs,
    });
    expect(await product.fetchQuote()).toEqual({
      sourceId: 'tston-usd',
      priceWad: 6n * WAD,
      sigmaWad: 170_000_000_000_000_000n,
      sampleTs: nowTs - 5,
    });
    const broken = createProductPriceAdapter({
      sourceId: 'broken',
      first: mk('a', 1n, 0n, nowTs),
      second: {
        sourceId: 'b',
        fetchQuote: async () => {
          throw new Error('source b down');
        },
      },
      nowTs,
    });
    await expect(broken.fetchQuote()).rejects.toThrow(/source b down/);

    const collection = await collectQuotes([
      mk('good', 5n * WAD, 10_000_000_000_000_000n, nowTs - 1),
      {
        sourceId: 'failing',
        fetchQuote: async () => {
          throw new Error('boom');
        },
      },
    ]);
    expect(collection.quotes).toHaveLength(1);
    expect(collection.failures).toEqual([{ sourceId: 'failing', error: 'boom' }]);

    const byzCollection = await collectQuotes([
      mk('ok-1', 5n * WAD, 10_000_000_000_000_000n, nowTs - 1),
      mk('ok-2', 5n * WAD, 10_000_000_000_000_000n, nowTs - 1),
      mk('ok-3', 5n * WAD, 10_000_000_000_000_000n, nowTs - 1),
      mk('byz', 1000n * WAD, 1_000_000_000_000_000n, nowTs - 1),
    ]);
    const agg = aggregateFeed(FEED_IDS.TON, byzCollection.quotes, {
      nowTs,
      maxAgeSec: 60,
      minSources: 3,
      sigmaFloorWad: 10_000_000_000_000_000n,
    });
    expect(agg.medianPriceWad).toBe(5n * WAD);
    expect(agg.usedSources).toBe(3);
    expect(agg.rejectedSources).toContain('byz');
  });
});

// ============================================================
// TMA encrypted PQ keystore + strict 4-slot leaf tracker
// ============================================================

class MemoryStorage implements StorageLike {
  readonly items = new Map<string, string>();
  failNextSet = false;
  getItem(key: string): string | null {
    return this.items.has(key) ? this.items.get(key)! : null;
  }
  setItem(key: string, value: string): void {
    if (this.failNextSet) {
      this.failNextSet = false;
      throw new Error('QuotaExceededError');
    }
    this.items.set(key, value);
  }
  removeItem(key: string): void {
    this.items.delete(key);
  }
}

describe('TMA Encrypted PQ Keystore & Leaf Tracker', () => {
  const secret: PqMasterSecretV1 = {
    version: 1,
    xmssHeight: 12,
    networkId: -239,
    masterSeedHex: '11'.repeat(32),
    pkSeedHex: '22'.repeat(32),
    xmssRootHex: '33'.repeat(32),
    tep911BackupHashHex: '44'.repeat(32),
  };
  const password = 'correct horse battery staple 42!';

  it('encrypts/decrypts with PBKDF2 310k + AES-256-GCM, fresh salt/IV and no plaintext leakage', async () => {
    const env1 = await encryptKeystore(secret, password);
    expect(env1.version).toBe(1);
    expect(env1.kdf).toMatchObject({
      name: 'PBKDF2',
      hash: 'SHA-256',
      iterations: 310_000,
    });
    expect(env1.cipher.name).toBe('AES-256-GCM');
    expect(Buffer.from(env1.kdf.saltB64, 'base64')).toHaveLength(16);
    expect(Buffer.from(env1.cipher.ivB64, 'base64')).toHaveLength(12);
    const serialized = JSON.stringify(env1);
    expect(serialized).not.toContain(secret.masterSeedHex);
    expect(serialized).not.toContain(secret.pkSeedHex);
    expect(serialized).not.toContain(password);
    expect(serialized).not.toContain('masterSeedHex');
    expect(serialized).not.toContain('pkSeedHex');

    expect(await decryptKeystore(env1, password)).toEqual(secret);

    const env2 = await encryptKeystore(secret, password);
    expect(env2.kdf.saltB64).not.toBe(env1.kdf.saltB64);
    expect(env2.cipher.ivB64).not.toBe(env1.cipher.ivB64);
    expect(env2.cipher.ciphertextB64).not.toBe(env1.cipher.ciphertextB64);
    expect(await decryptKeystore(env2, password)).toEqual(secret);

    await expect(decryptKeystore(env1, 'wrong password')).rejects.toThrow(
      /Invalid password or corrupted keystore/
    );
    const ctBytes = Buffer.from(env1.cipher.ciphertextB64, 'base64');
    ctBytes[0] ^= 0x01;
    const tampered = {
      ...env1,
      cipher: { ...env1.cipher, ciphertextB64: ctBytes.toString('base64') },
    };
    await expect(decryptKeystore(tampered, password)).rejects.toThrow(
      /Invalid password or corrupted keystore/
    );
  });

  it('validates encrypted envelope schema and rejects malformed import JSON', async () => {
    const env = await encryptKeystore(secret, password);
    const clone = (): any => JSON.parse(JSON.stringify(env));
    const badVersion = clone();
    badVersion.version = 2;
    expect(() => validateEncryptedKeystore(badVersion)).toThrow(/Unsupported keystore version/);
    const weakKdf = clone();
    weakKdf.kdf.iterations = 1000;
    expect(() => validateEncryptedKeystore(weakKdf)).toThrow(/exactly 310000/);
    const extraField = clone();
    extraField.masterSeedHex = secret.masterSeedHex;
    expect(() => validateEncryptedKeystore(extraField)).toThrow(/unexpected field/);
    const shortSalt = clone();
    shortSalt.kdf.saltB64 = Buffer.alloc(8).toString('base64');
    expect(() => validateEncryptedKeystore(shortSalt)).toThrow(/salt must be 16 bytes/);
    const shortIv = clone();
    shortIv.cipher.ivB64 = Buffer.alloc(4).toString('base64');
    expect(() => validateEncryptedKeystore(shortIv)).toThrow(/IV must be 12 bytes/);
    const badBase64 = clone();
    badBase64.cipher.ciphertextB64 = '***not-base64***';
    expect(() => validateEncryptedKeystore(badBase64)).toThrow(/base64/);

    await expect(importKeystoreJson('{bad json', password)).rejects.toThrow(/Malformed keystore JSON/);
    await expect(importKeystoreJson('{"version":2}', password)).rejects.toThrow(
      /missing field|Unsupported|schema/i
    );
    await expect(importKeystoreJson('x'.repeat(33000), password)).rejects.toThrow(/32 KiB/);
    await expect(importKeystoreJson(JSON.stringify(env), 'wrong password')).rejects.toThrow(
      /Invalid password/
    );

    const exported = await exportKeystoreJson(secret, password);
    expect(exported).not.toContain(secret.masterSeedHex);
    expect(exported).not.toContain(secret.pkSeedHex);
    expect(await importKeystoreJson(exported, password)).toEqual(secret);
  }, 30000);

  it('persists only ciphertext vault entries and unlocks in-memory roundtrip', async () => {
    const storage = new MemoryStorage();
    const vault = new EncryptedKeystoreVault(storage, KEYSTORE_STORAGE_KEY);
    expect(vault.loadEncrypted()).toBeNull();
    const env = await vault.saveSecret(secret, password);
    const raw = storage.getItem(KEYSTORE_STORAGE_KEY);
    expect(raw).not.toBeNull();
    expect(raw!).not.toContain(secret.masterSeedHex);
    expect(raw!).not.toContain(secret.pkSeedHex);
    expect(raw!).not.toContain(password);
    expect(Object.keys(JSON.parse(raw!)).sort()).toEqual(['cipher', 'kdf', 'version']);
    expect(vault.loadEncrypted()).toEqual(env);
    expect(await vault.unlock(password)).toEqual(secret);
    await expect(vault.unlock('nope')).rejects.toThrow(/Invalid password/);

    // Vault refuses to persist anything with plaintext secret fields
    expect(() =>
      vault.saveEncrypted({
        ...env,
        masterSeedHex: secret.masterSeedHex,
      } as any)
    ).toThrow(/unexpected field/);
    vault.clear();
    expect(vault.loadEncrypted()).toBeNull();
  }, 20000);

  it('tracks monotonic per-slot leaves across 4 slots and refuses reuse', () => {
    const storage = new MemoryStorage();
    const tracker = new FourSlotLeafTracker({
      height: 12,
      storage,
      storageKey: LEAF_TRACKER_STORAGE_KEY,
    });
    expect(tracker.slotCapacity).toBe(1024);
    expect(tracker.reserveNextLeaf(0)).toEqual({ slot: 0, offset: 0, leafIdx: 0 });
    expect(tracker.reserveNextLeaf(0)).toEqual({ slot: 0, offset: 1, leafIdx: 1 });
    expect(tracker.reserveNextLeaf(1)).toEqual({ slot: 1, offset: 0, leafIdx: 1024 });
    expect(tracker.reserveNextLeaf(2)).toEqual({ slot: 2, offset: 0, leafIdx: 2048 });
    expect(tracker.reserveNextLeaf(3)).toEqual({ slot: 3, offset: 0, leafIdx: 3072 });
    expect(tracker.getUsedOffsets(0)).toEqual([0, 1]);
    expect(tracker.getUsedOffsets(1)).toEqual([0]);
    expect(tracker.remaining(0)).toBe(1022);
    expect(tracker.getNextLeafIndex(0)).toBe(2);

    expect(() => tracker.consumeLeaf(0)).toThrow(LeafReuseError);
    expect(() => tracker.consumeOffset(0, 0)).toThrow(LeafReuseError);
    expect(() => tracker.consumeOffset(0, 5)).toThrow(LeafStateError);
    expect(tracker.consumeOffset(0, 2)).toEqual({ slot: 0, offset: 2, leafIdx: 2 });
    expect(() => tracker.consumeLeaf(2)).toThrow(LeafReuseError);
    expect(tracker.reserveNextLeaf(0).offset).toBe(3);
    expect(() => tracker.consumeLeaf(-1)).toThrow(LeafStateError);
    expect(() => tracker.consumeLeaf(1 << 12)).toThrow(LeafStateError);
    expect(() => tracker.reserveNextLeaf(4)).toThrow(LeafStateError);

    // Persisted state survives reload and still blocks reuse
    const raw = storage.getItem(LEAF_TRACKER_STORAGE_KEY);
    expect(raw).not.toBeNull();
    const parsed = JSON.parse(raw!);
    expect(parsed.version).toBe(1);
    expect(parsed.height).toBe(12);
    expect(parsed.slots[0].nextOffset).toBe(4);
    expect(parsed.slots[0].usedOffsets).toEqual([0, 1, 2, 3]);

    const reloaded = new FourSlotLeafTracker({
      height: 12,
      storage,
      storageKey: LEAF_TRACKER_STORAGE_KEY,
    });
    expect(reloaded.getNextLeafIndex(0)).toBe(4);
    expect(() => reloaded.consumeLeaf(0)).toThrow(LeafReuseError);
    expect(() => reloaded.consumeLeaf(3)).toThrow(LeafReuseError);
    expect(reloaded.reserveNextLeaf(0)).toEqual({ slot: 0, offset: 4, leafIdx: 4 });

    // Persistence failure rolls back in-memory mutation (no leaf handed out)
    storage.failNextSet = true;
    expect(() => reloaded.reserveNextLeaf(0)).toThrow(/QuotaExceededError/);
    expect(reloaded.getNextOffset(0)).toBe(5);
    expect(reloaded.reserveNextLeaf(0).offset).toBe(5);

    // Tampered/inconsistent persisted state is rejected on load
    const tampered = JSON.parse(storage.getItem(LEAF_TRACKER_STORAGE_KEY)!);
    tampered.slots[0].usedOffsets = [0, 1];
    storage.setItem(LEAF_TRACKER_STORAGE_KEY, JSON.stringify(tampered));
    expect(
      () =>
        new FourSlotLeafTracker({
          height: 12,
          storage,
          storageKey: LEAF_TRACKER_STORAGE_KEY,
        })
    ).toThrow(LeafStateError);

    expect(() => new FourSlotLeafTracker({ height: 1 })).toThrow(LeafStateError);
    expect(() => new FourSlotLeafTracker({ height: 17 })).toThrow(LeafStateError);
  });

  it('matches on-chain height-2 slot splitting, exhaustion and legacy offset seeding', () => {
    const tiny = new FourSlotLeafTracker({ height: 2 });
    expect(tiny.slotCapacity).toBe(1);
    expect(tiny.reserveNextLeaf(0)).toEqual({ slot: 0, offset: 0, leafIdx: 0 });
    expect(() => tiny.reserveNextLeaf(0)).toThrow(/exhausted/);
    expect(tiny.reserveNextLeaf(1)).toEqual({ slot: 1, offset: 0, leafIdx: 1 });
    expect(tiny.reserveNextLeaf(2).leafIdx).toBe(2);
    expect(tiny.reserveNextLeaf(3).leafIdx).toBe(3);
    expect(() => tiny.consumeLeaf(0)).toThrow(LeafReuseError);

    const seeded = new FourSlotLeafTracker({
      height: 12,
      initialState: makeFourSlotLeafState(12, [14, 3, 0, 0]),
    });
    expect(seeded.getNextLeafIndex(0)).toBe(14);
    expect(() => seeded.consumeLeaf(13)).toThrow(LeafReuseError);
    expect(seeded.consumeLeaf(14)).toEqual({ slot: 0, offset: 14, leafIdx: 14 });
    expect(seeded.getNextLeafIndex(0)).toBe(15);
    expect(seeded.reserveNextLeaf(1)).toEqual({ slot: 1, offset: 3, leafIdx: 1027 });
  });
});

// ============================================================
// Alert dispatcher & operational alert rules
// ============================================================

describe('Alert Dispatcher & Operational Alerts', () => {
  const alert = (key: string, ts = 1_000): AlertEvent => ({
    key,
    kind: 'CIRCUIT_BREAKER_TRIPPED',
    severity: 'critical',
    message: `alert ${key}`,
    timestamp: ts,
  });

  it('dedupes by key with per-key cooldown and retries failed sends', async () => {
    const sent: AlertEvent[] = [];
    let failNext = false;
    const sender: AlertSender = {
      async send(a) {
        if (failNext) {
          failNext = false;
          throw new Error('sender down');
        }
        sent.push(a);
      },
    };
    let now = 1_000;
    const dispatcher = new AlertDispatcher({
      sender,
      cooldownSec: 60,
      nowFn: () => now,
    });

    expect((await dispatcher.dispatch(alert('cb:0'))).status).toBe('sent');
    expect(sent).toHaveLength(1);
    const suppressed = await dispatcher.dispatch(alert('cb:0'), 1_030);
    expect(suppressed.status).toBe('suppressed');
    expect(suppressed.retryAfterSec).toBe(30);
    expect(sent).toHaveLength(1);
    // Different key is not suppressed
    expect((await dispatcher.dispatch(alert('cb:1'), 1_030)).status).toBe('sent');
    expect(sent).toHaveLength(2);
    // Cooldown expiry allows same key again
    expect((await dispatcher.dispatch(alert('cb:0'), 1_060)).status).toBe('sent');
    expect(sent).toHaveLength(3);

    failNext = true;
    const failed = await dispatcher.dispatch(alert('quarantine:2'), 1_070);
    expect(failed.status).toBe('failed');
    expect(failed.error).toMatch(/sender down/);
    const retried = await dispatcher.dispatch(alert('quarantine:2'), 1_071);
    expect(retried.status).toBe('sent');
    expect(sent).toHaveLength(4);

    const batch = await dispatcher.dispatchMany(
      [alert('gas:a'), alert('gas:a'), alert('gas:b')],
      2_000
    );
    expect(batch.sent).toBe(2);
    expect(batch.suppressed).toBe(1);
    expect(batch.failed).toBe(0);

    const exported = dispatcher.exportCooldowns();
    expect(exported['cb:0']).toBe(1_060);
    const restored = new AlertDispatcher({
      sender,
      cooldownSec: 60,
      nowFn: () => 2_010,
      initialCooldowns: exported,
    });
    expect((await restored.dispatch(alert('gas:b'), 2_010)).status).toBe('suppressed');
    expect(() => new AlertDispatcher({ sender, cooldownSec: -1 })).toThrow(/cooldown/);
  });

  it('sends Telegram Bot alerts with timeout, redaction and fatal error handling', async () => {
    const token = '123456789:AAFakeTokenForUnitTests1234567890';
    const chatId = '-1001234567890';
    const calls: Array<{ url: string; init?: any }> = [];
    const okFetch: any = async (url: string, init?: any) => {
      calls.push({ url, init });
      return { ok: true, status: 200, text: async () => '{"ok":true}' };
    };
    const sender = new TelegramBotSender({
      botToken: token,
      chatId,
      fetchFn: okFetch,
      timeoutMs: 1000,
    });
    await sender.send(alert('cb:0'));
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`https://api.telegram.org/bot${token}/sendMessage`);
    expect(calls[0].init.method).toBe('POST');
    expect(calls[0].init.headers['content-type']).toBe('application/json');
    const payload = JSON.parse(calls[0].init.body);
    expect(payload.chat_id).toBe(chatId);
    expect(payload.text).toContain('CIRCUIT_BREAKER_TRIPPED');
    expect(payload.text).toContain('alert cb:0');
    expect(payload.disable_web_page_preview).toBe(true);

    const abortingFetch: any = (_url: string, init?: any) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      });
    const timed = new TelegramBotSender({
      botToken: token,
      chatId,
      fetchFn: abortingFetch,
      timeoutMs: 15,
    });
    const timeoutErr = (await timed.send(alert('cb:1')).catch((e) => e)) as Error;
    expect(timeoutErr).toBeInstanceOf(Error);
    expect(timeoutErr.message).toMatch(/timed out/);
    expect(timeoutErr.message).not.toContain(token);

    const leakyFetch: any = async () => {
      throw new Error(`request failed for ${token}`);
    };
    const redacted = new TelegramBotSender({
      botToken: token,
      chatId,
      fetchFn: leakyFetch,
      timeoutMs: 1000,
    });
    const failErr = (await redacted.send(alert('cb:2')).catch((e) => e)) as Error;
    expect(failErr.message).not.toContain(token);
    expect(failErr.message).toContain('[REDACTED]');

    expect(() => new TelegramBotSender({ botToken: 'bad', chatId })).toThrow(/botToken/);
    expect(() => new TelegramBotSender({ botToken: token, chatId: 'bad chat id' })).toThrow(
      /chatId/
    );
  });

  it('sends HTTPS webhook alerts with bearer auth and rejects insecure URLs', async () => {
    const bearer = 'webhook-super-secret-token';
    const calls: Array<{ url: string; init?: any }> = [];
    const sender = new WebhookSender({
      webhookUrl: 'https://hooks.example.com/aegis',
      bearerToken: bearer,
      timeoutMs: 1000,
      fetchFn: async (url, init) => {
        calls.push({ url, init });
        return { ok: true, status: 202, text: async () => 'accepted' };
      },
    });
    await sender.send(alert('bad-debt:0'));
    expect(calls[0].url).toBe('https://hooks.example.com/aegis');
    expect(calls[0].init.headers.authorization).toBe(`Bearer ${bearer}`);
    const body = JSON.parse(calls[0].init.body);
    expect(body.key).toBe('bad-debt:0');
    expect(body.kind).toBe('CIRCUIT_BREAKER_TRIPPED');
    expect(JSON.stringify(body)).not.toContain(bearer);

    expect(
      () =>
        new WebhookSender({
          webhookUrl: 'http://hooks.example.com/aegis',
        })
    ).toThrow(/HTTPS is required/);
    expect(() => new WebhookSender({ webhookUrl: 'not-a-url' })).toThrow(/invalid URL/);
    expect(
      () =>
        new WebhookSender({
          webhookUrl: 'https://hooks.example.com/aegis',
          bearerToken: 'line1\r\nline2',
        })
    ).toThrow(/bearerToken/);

    const failing = new WebhookSender({
      webhookUrl: 'https://hooks.example.com/aegis',
      timeoutMs: 1000,
      fetchFn: async () => ({ ok: false, status: 503, text: async () => 'down' }),
    });
    await expect(failing.send(alert('w'))).rejects.toThrow(/HTTP status 503/);
  });

  it('derives all required operational alert categories and sends none when healthy', () => {
    const nowTs = 1_766_260_000;
    const unhealthy = deriveOperationalAlerts({
      nowTs,
      markets: [
        {
          marketId: 0,
          name: 'TON / USDT',
          paused: true,
          haltedInsolvent: true,
          badDebtSocialized: 123n,
          cbTriggered: true,
          cbUtilizationPct: 105.5,
          quarantinedCount: 2,
          quarantineAmountLoan: 500n,
          oracleAgeSec: 250,
          maxOracleAgeSec: 120,
        },
      ],
      gas: [{ account: 'pool-0', gasReserveNano: 100_000_000n, minGasReserveNano: 500_000_000n }],
    });
    const kinds = unhealthy.map((a) => a.kind).sort();
    expect(kinds).toEqual(
      [
        'BAD_DEBT_SOCIALIZED',
        'CIRCUIT_BREAKER_TRIPPED',
        'LOW_TON_GAS_RESERVE',
        'MARKET_HALTED_INSOLVENT',
        'MARKET_PAUSED',
        'ORACLE_EPOCH_STALE',
        'QUARANTINE_ACTIVE',
      ].sort()
    );
    expect(new Set(unhealthy.map((a) => a.key)).size).toBe(unhealthy.length);
    expect(unhealthy.every((a) => a.timestamp === nowTs)).toBe(true);
    expect(unhealthy.find((a) => a.kind === 'ORACLE_EPOCH_STALE')!.severity).toBe('critical');
    expect(unhealthy.find((a) => a.kind === 'LOW_TON_GAS_RESERVE')!.message).toContain('0.1 TON');

    const healthy = deriveOperationalAlerts({
      nowTs,
      markets: [
        {
          marketId: 0,
          name: 'TON / USDT',
          paused: false,
          haltedInsolvent: false,
          badDebtSocialized: 0n,
          cbTriggered: false,
          cbUtilizationPct: 25,
          quarantinedCount: 0,
          quarantineAmountLoan: 0n,
          oracleAgeSec: 5,
          maxOracleAgeSec: 120,
        },
      ],
      gas: [{ account: 'pool-0', gasReserveNano: 1_000_000_000n, minGasReserveNano: 500_000_000n }],
    });
    expect(healthy).toEqual([]);

    const nanOracle = deriveOperationalAlerts({
      nowTs,
      markets: [
        {
          marketId: 1,
          name: 'tsTON / USDT',
          paused: false,
          haltedInsolvent: false,
          badDebtSocialized: 0n,
          cbTriggered: false,
          quarantinedCount: 0,
          quarantineAmountLoan: 0n,
          oracleAgeSec: Number.NaN,
          maxOracleAgeSec: 120,
        },
      ],
    });
    expect(nanOracle.map((a) => a.kind)).toEqual(['ORACLE_EPOCH_STALE']);
    expect(nanOracle[0].severity).toBe('critical');
  });

  it('builds alert dispatchers from env and refuses partial Telegram credentials', async () => {
    expect(createAlertDispatcherFromEnv({})).toBeNull();
    expect(() =>
      createAlertDispatcherFromEnv({
        TELEGRAM_BOT_TOKEN: '123456789:AAFakeTokenForUnitTests1234567890',
      })
    ).toThrow(/both be set/);
    let attempts = 0;
    const dispatch = createAlertDispatcherFromEnv(
      {
        ALERT_COOLDOWN_SEC: '60',
        ALERT_WEBHOOK_URL: 'https://hooks.example.com/aegis',
        ALERT_WEBHOOK_BEARER_TOKEN: 'secret-token',
      },
      {
        nowFn: () => 2_000,
        fetchFn: async () => {
          attempts++;
          return { ok: true, status: 200, text: async () => 'ok' };
        },
      }
    );
    expect(dispatch).not.toBeNull();
    await dispatch!.dispatch(alert('k', 2_000), 2_000);
    await dispatch!.dispatch(alert('k', 2_001), 2_001);
    expect(attempts).toBe(1);
  });
});

// ============================================================
// Atomic checkpoint + runtime daemons
// ============================================================

describe('Atomic Checkpoint & Runtime Daemons', () => {
  const nowTs = 1_766_260_000;
  const silentLogger: DaemonLogger = {
    info: () => undefined,
    warn: () => undefined,
    error: () => undefined,
  };

  it('writes JSON atomically with BigInt roundtrip, 0600 mode and crash-safe overwrite', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-ckpt-'));
    try {
      const file = path.join(dir, 'state.json');
      const value = {
        version: 1,
        cycleCount: 123456789012345678901234567890n,
        nested: { negative: -5n, list: [1n, 2n, 'ok'] },
        plain: { a: 1, b: true, c: null },
      };
      await writeJsonAtomic(file, value);
      expect(await readJsonFile(file)).toEqual(value);
      expect((fs.statSync(file).mode & 0o777).toString(8)).toBe('600');
      expect(fs.readdirSync(dir)).toEqual(['state.json']);
      const raw = fs.readFileSync(file, 'utf8');
      expect(raw).toContain(BIGINT_TAG);

      // Overwrite cleanly, no temp files left behind
      await writeJsonAtomic(file, { version: 2, cycleCount: 2n });
      expect(await readJsonFile(file)).toEqual({ version: 2, cycleCount: 2n });
      expect(fs.readdirSync(dir).filter((f) => f.endsWith('.tmp'))).toEqual([]);

      // Serialization failure leaves original checkpoint untouched
      const circular: Record<string, unknown> = {};
      circular.self = circular;
      await expect(writeJsonAtomic(file, circular)).rejects.toThrow();
      expect(await readJsonFile(file)).toEqual({ version: 2, cycleCount: 2n });
      expect(fs.readdirSync(dir)).toEqual(['state.json']);

      // Non-finite numbers are refused
      expect(() => stringifyJsonBigInt({ bad: Number.NaN })).toThrow(/non-finite/);
      expect(parseJsonBigInt(stringifyJsonBigInt({ x: 9007199254740993n }))).toEqual({
        x: 9007199254740993n,
      });

      // Corrupt JSON rejected explicitly; missing file returns null
      const corrupt = path.join(dir, 'corrupt.json');
      fs.writeFileSync(corrupt, '{broken');
      await expect(readJsonFile(corrupt)).rejects.toThrow(/Malformed checkpoint JSON/);
      const store = new CheckpointStore<{ n: bigint }>(path.join(dir, 'missing.json'));
      expect(await store.load()).toBeNull();
      expect(await store.loadOrDefault(() => ({ n: 7n }))).toEqual({ n: 7n });
      await store.save({ n: 9n });
      expect(await store.load()).toEqual({ n: 9n });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('validates daemon env configs strictly and never leaks secret values', () => {
    const indexer = loadIndexerDaemonConfig({});
    expect(indexer.host).toBe('127.0.0.1');
    expect(indexer.port).toBe(8080);
    expect(indexer.rpcEndpoint).toBeNull();
    expect(indexer.minGasReserveNano).toBe(500_000_000n);
    expect(() => loadIndexerDaemonConfig({ PORT: '0' })).toThrow(/PORT/);
    expect(() => loadIndexerDaemonConfig({ PORT: '70000' })).toThrow(/PORT/);
    expect(() => loadIndexerDaemonConfig({ PORT: 'abc' })).toThrow(/PORT/);
    expect(() => loadIndexerDaemonConfig({ POOL_ADDRESS_MARKET_0: 'EQ_x' })).toThrow(/must all be set/);
    expect(() =>
      loadIndexerDaemonConfig({ RPC_ENDPOINT: 'https://rpc.example.com' })
    ).toThrow(/requires POOL_ADDRESS_MARKET_0/);
    const addr = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
    const wired = loadIndexerDaemonConfig({
      RPC_ENDPOINT: 'https://rpc.example.com',
      POOL_ADDRESS_MARKET_0: addr,
      POOL_ADDRESS_MARKET_1: addr,
      POOL_ADDRESS_MARKET_2: addr,
    });
    expect(wired.poolAddresses).toEqual([addr, addr, addr]);
    expect(() =>
      loadIndexerDaemonConfig({
        RPC_ENDPOINT: 'http://rpc.example.com',
        POOL_ADDRESS_MARKET_0: addr,
        POOL_ADDRESS_MARKET_1: addr,
        POOL_ADDRESS_MARKET_2: addr,
      })
    ).toThrow(/HTTPS/);

    const partialToken = '123456789:SUPERSECRETTOKENVALUE12345';
    const err = (() => {
      try {
        loadIndexerDaemonConfig({ TELEGRAM_BOT_TOKEN: partialToken });
        return null;
      } catch (e) {
        return e as Error;
      }
    })();
    expect(err).not.toBeNull();
    expect(err!.message).toMatch(/both be set/);
    expect(err!.message).not.toContain('SUPERSECRETTOKENVALUE');

    const oracle = loadOracleDaemonConfig({});
    expect(oracle.minSources).toBe(3);
    expect(oracle.startEpochId).toBe(1n);
    expect(oracle.pythTonPriceId).toBe(DEFAULT_PYTH_PRICE_IDS.TON_USD);
    expect(() => loadOracleDaemonConfig({ MIN_SOURCES: '0' })).toThrow(/MIN_SOURCES/);
    expect(() => loadOracleDaemonConfig({ MIN_SOURCES: '1' })).toThrow(/MIN_SOURCES/);
    expect(loadOracleDaemonConfig({ MIN_SOURCES: '2' }).minSources).toBe(2);
    expect(loadOracleDaemonConfig({ MIN_SOURCES: '3' }).minSources).toBe(3);
    expect(() => loadOracleDaemonConfig({ MIN_SOURCES: '33' })).toThrow(/MIN_SOURCES/);
    expect(() => loadOracleDaemonConfig({ PYTH_TON_PRICE_ID: '0x123' })).toThrow(/price id/);
    expect(() => loadOracleDaemonConfig({ ORACLE_START_EPOCH_ID: '0' })).toThrow(/>= 1/);
    expect(() => loadOracleDaemonConfig({ POLL_INTERVAL_MS: '50' })).toThrow(/POLL_INTERVAL_MS/);
    expect(() => loadOracleDaemonConfig({ PYTH_HERMES_URL: 'http://evil.example.com' })).toThrow(
      /HTTPS/
    );
    const feedAdapters = createOracleFeedAdapters(oracle);
    expect(feedAdapters.get(FEED_IDS.TON)!.length).toBe(4);
    expect(feedAdapters.get(FEED_IDS.USDT)!.length).toBe(5);
    expect(feedAdapters.get(FEED_IDS.TSTON)!.length).toBe(4);
    const feedSourceIds = (feedId: number) =>
      feedAdapters
        .get(feedId)!
        .map((a) => a.sourceId)
        .sort();
    expect(feedSourceIds(FEED_IDS.USDT)).toEqual([
      'binance-usdt-usd',
      'coinbase-usdt-usd',
      'kraken-usdt-usd',
      'okx-usdt-usd',
      'pyth-usdt-usd',
    ]);
    expect(feedSourceIds(FEED_IDS.TSTON)).toEqual([
      'stonfi-tston-usd',
      'tonstakers-x-binance-ton',
      'tonstakers-x-okx-ton',
      'tonstakers-x-pyth-ton',
    ]);
    for (const list of feedAdapters.values()) {
      expect(new Set(list.map((a) => a.sourceId)).size).toBe(list.length);
    }
    const withDedust = loadOracleDaemonConfig({
      DEDUST_TON_USDT_POOL: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c',
      DEDUST_TSTON_TON_POOL: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
    });
    const dedustAdapters = createOracleFeedAdapters(withDedust);
    expect(dedustAdapters.get(FEED_IDS.TON)!.length).toBe(5);
    expect(dedustAdapters.get(FEED_IDS.USDT)!.length).toBe(5);
    expect(dedustAdapters.get(FEED_IDS.TSTON)!.length).toBe(5);
    expect(
      dedustAdapters
        .get(FEED_IDS.TSTON)!
        .map((a) => a.sourceId)
    ).toContain('dedust-tston-x-pyth-ton');
    expect(
      dedustAdapters
        .get(FEED_IDS.TON)!
        .map((a) => a.sourceId)
    ).toContain('dedust-ton-usd');

    const liquidator = loadLiquidatorDaemonConfig({});
    expect(liquidator.minMarginUsdWad).toBe(WAD);
    expect(liquidator.cooldownSec).toBe(30);
    expect(() => loadLiquidatorDaemonConfig({ POLICY_MIN_MARGIN_USD: '0' })).toThrow(
      /POLICY_MIN_MARGIN_USD/
    );
    expect(() =>
      loadLiquidatorDaemonConfig({ POLICY_MAX_GLOBAL_TX_PER_MINUTE: '0' })
    ).toThrow(/POLICY_MAX_GLOBAL_TX_PER_MINUTE/);
    expect(() =>
      loadLiquidatorDaemonConfig({ RPC_ENDPOINT: 'https://rpc.example.com' })
    ).toThrow(/both be set/);
    expect(() =>
      loadLiquidatorDaemonConfig({
        RPC_ENDPOINT: 'https://rpc.example.com',
        POOL_ADDRESS: 'bad address!',
      })
    ).toThrow(/POOL_ADDRESS/);
  });

  it('handles SIGTERM/SIGINT gracefully, heartbeat, tick errors and listener cleanup', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-daemon-'));
    try {
      const heartbeat = path.join(dir, 'healthy');
      const emitter = new EventEmitter();
      let ticks = 0;
      let shutdown: { reason: string; tick: number } | null = null;
      const handle = startDaemon({
        name: 'test-daemon',
        pollIntervalMs: 5,
        healthcheckPath: heartbeat,
        signalSource: emitter as any,
        logger: silentLogger,
        tick: async () => {
          ticks++;
          await new Promise((resolve) => setTimeout(resolve, 1));
        },
        onShutdown: async (ctx) => {
          shutdown = { reason: ctx.reason, tick: ctx.tick };
        },
      });
      const waitFor = async (cond: () => boolean): Promise<void> => {
        const start = Date.now();
        while (!cond()) {
          if (Date.now() - start > 2_000) throw new Error('waitFor timeout');
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
      };
      await waitFor(() => ticks >= 2);
      expect(fs.existsSync(heartbeat)).toBe(true);
      expect(emitter.listenerCount('SIGTERM')).toBe(1);
      expect(emitter.listenerCount('SIGINT')).toBe(1);
      emitter.emit('SIGTERM');
      await handle.done;
      expect(shutdown!.reason).toBe('SIGTERM');
      expect(handle.isRunning()).toBe(false);
      expect(emitter.listenerCount('SIGTERM')).toBe(0);
      expect(emitter.listenerCount('SIGINT')).toBe(0);
      const countAtStop = ticks;
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(ticks).toBe(countAtStop);

      // SIGINT path
      const emitter2 = new EventEmitter();
      let shutdown2: string | null = null;
      const handle2 = startDaemon({
        name: 'test-sigint',
        pollIntervalMs: 10,
        signalSource: emitter2 as any,
        logger: silentLogger,
        tick: async () => undefined,
        onShutdown: async (ctx) => {
          shutdown2 = ctx.reason;
        },
      });
      await new Promise((resolve) => setTimeout(resolve, 15));
      emitter2.emit('SIGINT');
      await handle2.done;
      expect(shutdown2).toBe('SIGINT');

      // Consecutive error threshold stops daemon
      const emitter3 = new EventEmitter();
      let errShutdown: string | null = null;
      const errorLogs: string[] = [];
      const handle3 = startDaemon({
        name: 'test-errors',
        pollIntervalMs: 5,
        maxConsecutiveErrors: 2,
        signalSource: emitter3 as any,
        logger: {
          info: () => undefined,
          warn: () => undefined,
          error: (m) => errorLogs.push(m),
        },
        tick: async () => {
          throw new Error('boom');
        },
        onShutdown: async (ctx) => {
          errShutdown = ctx.reason;
        },
      });
      await handle3.done;
      expect(errShutdown).toBe('max-consecutive-errors');
      expect(errorLogs.length).toBeGreaterThanOrEqual(2);

      expect(() => startDaemon({ name: 'bad', pollIntervalMs: 0, tick: async () => undefined })).toThrow(
        /pollIntervalMs/
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('runs OracleDaemon offline cycles with aggregated feeds and BigInt checkpoint persistence', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-oracle-'));
    try {
      const file = path.join(dir, 'oracle.json');
      const cfg = { ...loadOracleDaemonConfig({}), checkpointPath: file };
      const mk = (sourceId: string, priceWad: bigint, ts = nowTs - 1): PriceSourceAdapter => ({
        sourceId,
        fetchQuote: async () => ({
          sourceId,
          priceWad,
          sigmaWad: 10_000_000_000_000_000n,
          sampleTs: ts,
        }),
      });
      const adaptersByFeed = new Map<number, PriceSourceAdapter[]>([
        [FEED_IDS.TON, [mk('a', 5n * WAD), mk('b', 5n * WAD), mk('c', 5n * WAD)]],
        [FEED_IDS.USDT, [mk('a', WAD), mk('b', WAD), mk('c', WAD)]],
        [
          FEED_IDS.TSTON,
          [
            mk('a', 5_300_000_000_000_000_000n),
            mk('b', 5_300_000_000_000_000_000n),
            mk('c', 5_300_000_000_000_000_000n),
          ],
        ],
      ]);
      const store = new CheckpointStore<OracleCheckpointV1>(file);
      const daemon = new OracleDaemon(cfg, {
        adaptersByFeed,
        store,
        nowFn: () => nowTs,
        logger: silentLogger,
      });
      const first = await daemon.runCycle(nowTs);
      expect(first.version).toBe(1);
      expect(first.cycleCount).toBe(1n);
      expect(first.lastEpochId).toBe(1n);
      expect(first.lastEpochTs).toBe(nowTs);
      expect(first.lastRootHex).toMatch(/^[0-9a-f]{64}$/);
      expect(first.lastPayloadHashHex).toMatch(/^[0-9a-f]{64}$/);
      expect(first.feeds).toHaveLength(3);
      expect(first.feeds.find((f) => f.feedId === 0)!.medianPriceWad).toBe(5n * WAD);
      const loaded = await store.load();
      expect(loaded).toEqual(first);
      expect(loaded!.cycleCount).toBe(1n);

      const second = await daemon.runCycle(nowTs + 30);
      expect(second.cycleCount).toBe(2n);
      expect(second.lastEpochId).toBe(2n);
      expect(second.lastEpochTs).toBe(nowTs + 30);
      await expect(daemon.runCycle(nowTs + 10)).rejects.toThrow(/older/);

      // Persisted bad schema is rejected on a fresh daemon
      await writeJsonAtomic(file, { version: 1, cycleCount: 'not-bigint' });
      const fresh = new OracleDaemon(cfg, {
        adaptersByFeed,
        store,
        nowFn: () => nowTs + 60,
        logger: silentLogger,
      });
      await expect(fresh.runCycle(nowTs + 60)).rejects.toThrow(/Invalid oracle checkpoint/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('runs LiquidatorDaemon offline with policy state persistence and duplicate suppression', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-liq-'));
    try {
      const file = path.join(dir, 'liquidator.json');
      const cfg = { ...loadLiquidatorDaemonConfig({}), checkpointPath: file };
      const owner = `0:${'ab'.repeat(32)}`;
      const candidate = (now: number): LiquidationCandidate => ({
        marketId: 0,
        owner,
        healthFactorWad: wad(0.95),
        oracleAgeSec: 5,
        maxOracleAgeSec: 120,
        relativeSpreadWad: wad(0.005),
        maxRelativeSpreadWad: wad(0.02),
        debtAmt: 500_000_000n,
        seizeAmt: 110_000_000_000n,
        expectedProfitUsdWad: wad(12.0),
        gasCostUsdWad: wad(0.5),
        marketHaltedInsolvent: false,
        nowTs: now,
      });
      const provider: LiquidationOpportunityProvider = {
        listCandidates: (now) => [candidate(now)],
        getOperationalSnapshot: () => null,
      };
      const broadcasts: string[] = [];
      const store = new CheckpointStore<any>(file);
      const daemon = new LiquidatorDaemon(cfg, {
        provider,
        broadcaster: async (c) => {
          broadcasts.push(c.owner);
        },
        store,
        nowFn: () => nowTs,
        logger: silentLogger,
      });
      const cp1 = await daemon.runCycle(nowTs);
      expect(cp1.cycleCount).toBe(1n);
      expect(cp1.processedCandidates).toBe(1n);
      expect(cp1.broadcasts).toBe(1n);
      expect(broadcasts).toHaveLength(1);
      const persisted = await store.load();
      expect(persisted.cycleCount).toBe(1n);
      expect(persisted.broadcasts).toBe(1n);
      expect(Object.keys(persisted.policyState.inFlightKeys)).toHaveLength(1);

      // Fresh daemon restores policy state from checkpoint and suppresses duplicate
      const daemon2 = new LiquidatorDaemon(cfg, {
        provider,
        broadcaster: async (c) => {
          broadcasts.push(c.owner);
        },
        store,
        nowFn: () => nowTs + 5,
        logger: silentLogger,
      });
      const cp2 = await daemon2.runCycle(nowTs + 5);
      expect(cp2.cycleCount).toBe(2n);
      expect(cp2.broadcasts).toBe(1n);
      expect(broadcasts).toHaveLength(1);

      // Broadcaster failure does not increment broadcast counter
      const cp3Daemon = new LiquidatorDaemon(cfg, {
        provider: {
          listCandidates: (now) => [candidate(now)],
          getOperationalSnapshot: () => null,
        },
        broadcaster: async () => {
          throw new Error('tx rejected');
        },
        store: new CheckpointStore<any>(path.join(dir, 'failing.json')),
        nowFn: () => nowTs,
        logger: silentLogger,
      });
      const cp3 = await cp3Daemon.runCycle(nowTs);
      expect(cp3.broadcasts).toBe(0n);
      expect(cp3.processedCandidates).toBe(1n);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('derives dynamic oracle staleness + quarantine alerts from indexer state', () => {
    const state = createDefaultIndexerState(nowTs);
    state.epochTs = nowTs - 300;
    state.markets[0].oracleAgeSec = 5;
    const snapshot = indexerStateToOperationalSnapshot(state, nowTs, {
      epochMaxAgeSec: 120,
      gas: [{ account: 'pool-0', gasReserveNano: 1n, minGasReserveNano: 10n }],
    });
    const alerts = deriveOperationalAlerts(snapshot);
    const keys = alerts.map((a) => a.key);
    expect(keys).toContain('oracle-stale:0');
    expect(keys).toContain('quarantine:0');
    expect(keys).toContain('gas:pool-0');
    expect(alerts.find((a) => a.key === 'oracle-stale:0')!.severity).toBe('critical');
  });
});

// ============================================================
// TON Connect manifest + TMA CSP/XSS static invariants
// ============================================================

describe('TMA TON Connect Manifest & Static Security Invariants', () => {
  it('ships a valid placeholder HTTPS TON Connect manifest with clean name and 192px icon', () => {
    const manifestPath = path.resolve(
      __dirname,
      '../src/tma/public/tonconnect-manifest.json'
    );
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    for (const key of ['url', 'name', 'iconUrl', 'termsOfUseUrl', 'privacyPolicyUrl']) {
      expect(typeof manifest[key]).toBe('string');
      expect(manifest[key].length).toBeGreaterThan(0);
    }
    for (const key of ['url', 'iconUrl', 'termsOfUseUrl', 'privacyPolicyUrl']) {
      const u = new URL(manifest[key]);
      expect(u.protocol).toBe('https:');
    }
    expect(new URL(manifest.url).hostname).toBe('tinta.inf-dev.org');
    expect(manifest.name).toBe('Tinta Protocol');
    expect(manifest.name).not.toMatch(/PLACEHOLDER/i);

    const iconPath = path.resolve(
      __dirname,
      '../src/tma/public/tonconnect-icon-192.png'
    );
    expect(fs.existsSync(iconPath)).toBe(true);
    const icon = fs.readFileSync(iconPath);
    expect(Array.from(icon.subarray(0, 8))).toEqual([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    ]);
    expect(icon.readUInt32BE(16)).toBe(192);
    expect(icon.readUInt32BE(20)).toBe(192);

    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(main).toContain("from './pqKeystore'");
    expect(main).not.toContain('innerHTML');
    expect(main).not.toContain('sessionStorage');
    expect(main).not.toContain('indexedDB');
    expect(main).not.toContain('document.write');
    expect(main).not.toContain('eval(');
    expect(main).not.toContain('new Function');
    expect(main).toContain('FourSlotLeafTracker');
    expect(main).toContain('EncryptedKeystoreVault');
  });

  it('API-L-05 release guard rejects placeholder manifest/JS only when release-checked', () => {
    const scriptPath = path.resolve(__dirname, '../scripts/check-release-manifest.mjs');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-release-check-'));
    try {
      const manifestPath = path.join(dir, 'tonconnect-manifest.json');
      const assetsDir = path.join(dir, 'assets');
      fs.mkdirSync(assetsDir, { recursive: true });
      const jsPath = path.join(assetsDir, 'index-abc.js');
      fs.writeFileSync(
        manifestPath,
        JSON.stringify({
          url: 'https://aegis-tma.example.com',
          name: 'Aegis TON-PQ [PLACEHOLDER: replace example.com]',
        })
      );
      fs.writeFileSync(jsPath, 'const fallback = "https://aegis-testnet-api.example.com";');

      // Normal dev/CI build path without AEGIS_RELEASE_CHECK=1 stays green.
      const dev = spawnSync(process.execPath, [scriptPath, '--dist', dir], {
        env: { ...process.env, AEGIS_RELEASE_CHECK: '' },
        encoding: 'utf8',
      });
      expect(dev.status).toBe(0);
      expect(dev.stdout).toMatch(/skipped/i);

      // AEGIS_RELEASE_CHECK=1 fails on placeholder manifest and built JS.
      const release = spawnSync(process.execPath, [scriptPath, '--dist', dir], {
        env: { ...process.env, AEGIS_RELEASE_CHECK: '1' },
        encoding: 'utf8',
      });
      expect(release.status).toBe(1);
      expect(release.stderr).toMatch(/PLACEHOLDER/i);
      expect(release.stderr).toMatch(/example\.com/i);
      expect(release.stderr).toContain('tonconnect-manifest.json');
      expect(release.stderr).toContain('index-abc.js');

      // Clean release artifacts pass.
      fs.writeFileSync(
        manifestPath,
        JSON.stringify({
          url: 'https://aegis-tma.ton',
          name: 'Aegis TON-PQ',
          iconUrl: 'https://aegis-tma.ton/icon.png',
          termsOfUseUrl: 'https://aegis-tma.ton/terms-of-use.html',
          privacyPolicyUrl: 'https://aegis-tma.ton/privacy-policy.html',
        })
      );
      fs.writeFileSync(
        path.join(dir, 'icon.png'),
        Buffer.from([0x89, 0x50, 0x4e, 0x47])
      );
      fs.writeFileSync(
        path.join(dir, 'terms-of-use.html'),
        '<!doctype html><html lang="en"><head><title>Terms of Use</title></head><body>Terms of Use</body></html>'
      );
      fs.writeFileSync(
        path.join(dir, 'privacy-policy.html'),
        '<!doctype html><html lang="en"><head><title>Privacy Policy</title></head><body>Privacy Policy</body></html>'
      );
      fs.writeFileSync(jsPath, 'console.log("release-ok");');
      const vendoredLibPath = path.join(assetsDir, 'lib-vendor.js');
      fs.writeFileSync(
        vendoredLibPath,
        'function Ci(e=""){const t=new URL("https://example.com");return t.search=e,t}'
      );
      const clean = spawnSync(process.execPath, [scriptPath, '--dist', dir], {
        env: { ...process.env, AEGIS_RELEASE_CHECK: '1' },
        encoding: 'utf8',
      });
      expect(clean.status).toBe(0);
      expect(clean.stdout).toMatch(/release artifacts clean/i);

      // Non-vendored example.com leaks inside a lib-*.js chunk still fail.
      fs.writeFileSync(
        vendoredLibPath,
        'const leak = "https://aegis-testnet-api.example.com";'
      );
      const libLeak = spawnSync(process.execPath, [scriptPath, '--dist', dir], {
        env: { ...process.env, AEGIS_RELEASE_CHECK: '1' },
        encoding: 'utf8',
      });
      expect(libLeak.status).toBe(1);
      expect(libLeak.stderr).toContain('assets/lib-vendor.js');
      expect(libLeak.stderr).toMatch(/example\.com/i);
      fs.rmSync(vendoredLibPath);

      // Missing manifest fails closed in release mode.
      fs.rmSync(manifestPath);
      const missing = spawnSync(process.execPath, [scriptPath, '--dist', dir], {
        env: { ...process.env, AEGIS_RELEASE_CHECK: '1' },
        encoding: 'utf8',
      });
      expect(missing.status).toBe(1);
      expect(missing.stderr).toMatch(/missing tonconnect-manifest\.json/i);

      const pkg = JSON.parse(
        fs.readFileSync(path.resolve(__dirname, '../package.json'), 'utf8')
      );
      expect(pkg.scripts.build).toContain('scripts/check-release-manifest.mjs');
      expect(pkg.scripts['check:release']).toContain('--release');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ============================================================
// Real WASM PQ signing + cli-rs `aegis-pq-keystore` v1 interop
// ============================================================

const REAL_WASM_PATH = path.resolve(
  __dirname,
  '../src/tma/public/aegis_pq_wasm.wasm'
);

function u8(fill: number, len = 32): Uint8Array {
  return new Uint8Array(len).fill(fill);
}

function hexOf(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

const originalNavigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

function setTestNavigator(value: unknown): void {
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    writable: true,
    value,
  });
}

function restoreTestNavigator(): void {
  if (originalNavigatorDescriptor) {
    Object.defineProperty(globalThis, 'navigator', originalNavigatorDescriptor);
  } else {
    delete (globalThis as { navigator?: unknown }).navigator;
  }
}

/** Installs an in-process mock of the Web Locks API (`navigator.locks.request`). */
function installInProcessNavigatorLocks(): {
  locks: { request<T>(name: string, callback: () => T | Promise<T>): Promise<T> };
  calls: string[];
} {
  const tails = new Map<string, Promise<unknown>>();
  const calls: string[] = [];
  const locks = {
    request<T>(name: string, callback: () => T | Promise<T>): Promise<T> {
      calls.push(name);
      const previous = tails.get(name) ?? Promise.resolve();
      const run = previous.then(
        () => callback(),
        () => callback()
      );
      tails.set(
        name,
        run.then(
          () => undefined,
          () => undefined
        )
      );
      return run;
    },
  };
  setTestNavigator({ locks });
  return { locks, calls };
}

describe('TMA Real WASM + aegis-pq-keystore v1 Interop', () => {
  beforeEach(() => {
    installInProcessNavigatorLocks();
  });

  afterEach(() => {
    restoreTestNavigator();
  });

  it('derives golden XMSS roots and sparse H=12 WOTS+C signature via real aegis_pq_wasm.wasm', async () => {
    const wasm = await loadAegisWasm(REAL_WASM_PATH);
    const loadWasm = () => loadAegisWasm(REAL_WASM_PATH);
    const masterSeed = u8(0x11);
    const pkSeed = u8(0x22);
    const contractAddr = u8(0x33);
    const payloadHash = u8(0x44);

    const root2 = await computeAegisPqXmssRoot({
      masterSeed,
      pkSeed,
      height: 2,
      loadWasm,
    });
    expect(wasmBytesToHex(root2)).toBe(
      'f01b908d41902c61df71130de9d25756d3db343263f3d79af3196c75b03933da'
    );

    const sparseRoot = await computeAegisPqXmssRoot({
      masterSeed,
      pkSeed,
      height: 12,
      activeLeaves: [0, 5, 1024, 3071],
      wasm,
    });
    const SPARSE_ROOT =
      '996995601a9fdca32e4097bee79311f6a3d09093cb20041141ae4c86c7923d35';
    expect(wasmBytesToHex(sparseRoot)).toBe(SPARSE_ROOT);

    const fullRoot12 = await computeAegisPqXmssRoot({
      masterSeed,
      pkSeed,
      height: 12,
      wasm,
    });
    expect(wasmBytesToHex(fullRoot12)).toBe(
      '3419f4522d75c443de3d68d4bf4e4bb899901894760fd0eb9673f31d7108379c'
    );

    const msgHash = wasm.msgHash({
      workchain: 0,
      contractAddr,
      networkId: -239,
      leafIdx: 5,
      validUntil: 1766260000,
      payloadHash,
    });
    expect(wasmBytesToHex(msgHash)).toBe(
      'b45ffd9685c44f20c241ad3e795691d7898c54542fa5b4e4eb5d3843a78bd07d'
    );

    const sig = await signAegisPqWots({
      masterSeed,
      pkSeed,
      height: 12,
      leafIdx: 5,
      validUntil: 1766260000,
      msgHash,
      activeLeaves: [0, 5, 1024, 3071],
      maxAttempts: 5_000_000,
      wasm,
    });
    expect(sig.leafIdx).toBe(5);
    expect(sig.validUntil).toBe(1766260000);
    expect(sig.counter).toBe(49191);
    expect(sig.chains).toHaveLength(136);
    expect(sig.authPath).toHaveLength(12);
    expect(sig.signature.length).toBe(4 + 136 * 32 + 12 * 32);
    // Golden parity through the TMA keystore wrapper
    expect(wasmBytesToHex(sig.chains[0])).toBe(
      '23bf3d292dc7996a0d1999d2afead5da1d1be4ed5d646db1af5f0f1997a412d7'
    );
    expect(wasmBytesToHex(sig.chains[135])).toBe(
      'f6be6390c3652f3201a9378bb17714b4945927ccb595b3e7ae8226675647bdd6'
    );
    expect(wasmBytesToHex(sig.authPath[0])).toBe(
      'f9f26405db253bb1222d639d562a947579d31836edcdc7e8bdab0253578267ce'
    );
    expect(wasmBytesToHex(sig.authPath[11])).toBe(
      '5aac97ea3372a4d14f3f748331f5c5c5bff30c354cbc1cd08b4b9e57e2df20f6'
    );

    const pkSeedHex = hexOf(pkSeed);
    expect(
      await verifyAegisPqWots({
        msgHash,
        pkSeedHex,
        rootHex: SPARSE_ROOT,
        height: 12,
        leafIdx: 5,
        signature: sig,
        wasm,
      })
    ).toBe(true);
    expect(
      await verifyAegisPqWots({
        msgHash,
        pkSeedHex,
        rootHex: SPARSE_ROOT,
        height: 12,
        leafIdx: 5,
        signature: sig.signature,
        wasm,
      })
    ).toBe(true);
    const badMsg = new Uint8Array(msgHash);
    badMsg[0] ^= 0x01;
    expect(
      await verifyAegisPqWots({
        msgHash: badMsg,
        pkSeedHex,
        rootHex: SPARSE_ROOT,
        height: 12,
        leafIdx: 5,
        signature: sig.signature,
        wasm,
      })
    ).toBe(false);
    const badSig = new Uint8Array(sig.signature);
    badSig[4] ^= 0x01;
    expect(
      await verifyAegisPqWots({
        msgHash,
        pkSeedHex,
        rootHex: SPARSE_ROOT,
        height: 12,
        leafIdx: 5,
        signature: badSig,
        wasm,
      })
    ).toBe(false);
    expect(
      await verifyAegisPqWots({
        msgHash,
        pkSeedHex,
        rootHex: SPARSE_ROOT,
        height: 12,
        leafIdx: 6,
        signature: sig.signature,
        wasm,
      })
    ).toBe(false);
  }, 30000);

  it('roundtrips exact aegis-pq-keystore v1 JSON + canonical AAD, fresh salt/IV, tamper and wrong-password rejection', async () => {
    const masterSeed = u8(0x5a);
    const pkSeed = u8(0xa5);
    const passphrase = 'aegis-keystore-v1-interop-pass!';
    const height = 4;
    const loadWasm = () => loadAegisWasm(REAL_WASM_PATH);

    const ks = await createAegisPqKeystore({
      masterSeed,
      pkSeed,
      height,
      passphrase,
      loadWasm,
    });

    // Exact cli-rs wire schema
    expect(Object.keys(ks).sort()).toEqual([
      'cipher',
      'crypto',
      'format',
      'kdf',
      'kdf_iterations',
      'public',
      'version',
    ]);
    expect(ks.format).toBe(AEGIS_KEYSTORE_FORMAT);
    expect(ks.format).toBe('aegis-pq-keystore');
    expect(ks.version).toBe(1);
    expect(ks.kdf).toBe(AEGIS_KEYSTORE_KDF);
    expect(ks.kdf).toBe('PBKDF2-HMAC-SHA256');
    expect(ks.kdf_iterations).toBe(AEGIS_KEYSTORE_KDF_ITERATIONS);
    expect(ks.kdf_iterations).toBe(310_000);
    expect(ks.cipher).toBe('AES-256-GCM');
    expect(Object.keys(ks.public).sort()).toEqual([
      'fingerprint_sha256',
      'height',
      'leaf_count',
      'pk_seed_hex',
      'root_hex',
      'scheme',
      'slot_capacity',
      'slots',
    ]);
    expect(ks.public.scheme).toBe('WOTS+C-256-Fast');
    expect(ks.public.height).toBe(height);
    expect(ks.public.leaf_count).toBe(1 << height);
    expect(ks.public.slot_capacity).toBe(1 << (height - 2));
    expect(ks.public.pk_seed_hex).toBe(hexOf(pkSeed));
    expect(ks.public.root_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(ks.public.slots).toHaveLength(4);
    expect(ks.public.slots).toEqual([
      { slot: 0, capacity: 4, next_leaf: 0, bitmap: '0x0000000000000000' },
      { slot: 1, capacity: 4, next_leaf: 0, bitmap: '0x0000000000000000' },
      { slot: 2, capacity: 4, next_leaf: 0, bitmap: '0x0000000000000000' },
      { slot: 3, capacity: 4, next_leaf: 0, bitmap: '0x0000000000000000' },
    ]);
    expect(Object.keys(ks.crypto).sort()).toEqual([
      'aad_sha256_hex',
      'ciphertext_hex',
      'iv_hex',
      'salt_hex',
    ]);
    expect(ks.crypto.salt_hex).toMatch(/^[0-9a-f]{32}$/);
    expect(ks.crypto.iv_hex).toMatch(/^[0-9a-f]{24}$/);
    expect(ks.crypto.ciphertext_hex).toMatch(/^[0-9a-f]{96}$/);
    expect(ks.crypto.aad_sha256_hex).toMatch(/^[0-9a-f]{64}$/);

    // Fingerprint formula parity (Node crypto cross-check)
    const expectedFingerprint = createHash('sha256')
      .update(Buffer.from('AEGIS-PQ-FINGERPRINT-v1', 'ascii'))
      .update(Buffer.from(ks.public.root_hex, 'hex'))
      .update(Buffer.from(ks.public.pk_seed_hex, 'hex'))
      .update(Buffer.from([height]))
      .digest('hex');
    expect(ks.public.fingerprint_sha256).toBe(expectedFingerprint);
    expect(computeAegisKeystoreFingerprint(ks.public.root_hex, ks.public.pk_seed_hex, height)).toBe(
      expectedFingerprint
    );

    // Canonical AAD string + SHA-256 parity
    const expectedAad =
      `aegis-pq-keystore:v1:WOTS+C-256-Fast:${ks.public.root_hex}:${ks.public.pk_seed_hex}:${height}:` +
      '0:0:0x0000000000000000|1:0:0x0000000000000000|2:0:0x0000000000000000|3:0:0x0000000000000000';
    expect(buildAegisPqKeystoreAad(ks.public)).toBe(expectedAad);
    const expectedAadHash = createHash('sha256').update(expectedAad, 'utf8').digest('hex');
    expect(ks.crypto.aad_sha256_hex).toBe(expectedAadHash);
    expect(sha256Hex(expectedAad)).toBe(expectedAadHash);

    // Export JSON never leaks the plaintext master seed or passphrase
    const exported = exportAegisPqKeystoreJson(ks);
    expect(exported).not.toContain(hexOf(masterSeed));
    expect(exported).not.toContain(passphrase);
    expect(exported).not.toContain('master_seed');
    expect(exported).not.toContain('masterSeed');
    expect(exported).toContain('"format": "aegis-pq-keystore"');
    expect(exported).toContain('"aad_sha256_hex"');

    const imported = await importAegisPqKeystoreJson(exported, passphrase);
    expect(imported.masterSeedHex).toBe(hexOf(masterSeed));
    expect(imported.rootHex).toBe(ks.public.root_hex);
    expect(imported.pkSeedHex).toBe(ks.public.pk_seed_hex);
    expect(imported.height).toBe(height);
    expect(imported.public).toEqual(ks.public);
    imported.masterSeed.fill(0);

    await expect(importAegisPqKeystoreJson(exported, 'wrong password')).rejects.toThrow(
      /Invalid password or corrupted keystore/
    );
    await expect(importAegisPqKeystoreJson('{not json', passphrase)).rejects.toThrow(
      /Malformed keystore JSON/
    );
    await expect(
      importAegisPqKeystoreJson(JSON.stringify({ ...ks, extra: 1 }), passphrase)
    ).rejects.toThrow(/unexpected field/);
    await expect(
      importAegisPqKeystoreJson('x'.repeat(40_000), passphrase)
    ).rejects.toThrow(/32 KiB/);

    // Fresh random 16-byte salt + 12-byte IV on every save/re-encryption
    const reencrypted = await reencryptAegisPqKeystore(ks, passphrase);
    expect(reencrypted.crypto.salt_hex).not.toBe(ks.crypto.salt_hex);
    expect(reencrypted.crypto.iv_hex).not.toBe(ks.crypto.iv_hex);
    expect(reencrypted.crypto.ciphertext_hex).not.toBe(ks.crypto.ciphertext_hex);
    expect(reencrypted.crypto.aad_sha256_hex).toBe(ks.crypto.aad_sha256_hex);
    expect(reencrypted.public).toEqual(ks.public);
    const dec2 = await decryptAegisPqKeystore(reencrypted, passphrase);
    expect(dec2.masterSeedHex).toBe(hexOf(masterSeed));
    dec2.masterSeed.fill(0);

    // Public metadata tamper -> AAD hash mismatch rejection
    const tamperedPublic: any = JSON.parse(JSON.stringify(ks));
    tamperedPublic.public.slots[0].next_leaf = 1;
    expect(() => validateAegisPqKeystore(tamperedPublic)).toThrow(/AAD hash mismatch/);
    await expect(importAegisPqKeystoreJson(JSON.stringify(tamperedPublic), passphrase)).rejects.toThrow(
      /AAD hash mismatch/
    );

    // Recomputing aad_sha256_hex for tampered metadata still fails GCM AAD auth
    const tamperedAad: any = JSON.parse(JSON.stringify(ks));
    tamperedAad.public.slots[0].next_leaf = 1;
    tamperedAad.crypto.aad_sha256_hex = createHash('sha256')
      .update(buildAegisPqKeystoreAad(tamperedAad.public), 'utf8')
      .digest('hex');
    expect(() => validateAegisPqKeystore(tamperedAad)).not.toThrow();
    await expect(decryptAegisPqKeystore(tamperedAad, passphrase)).rejects.toThrow(
      /Invalid password or corrupted keystore/
    );

    // Ciphertext tamper rejection
    const tamperedCt: any = JSON.parse(JSON.stringify(ks));
    const ct = Buffer.from(tamperedCt.crypto.ciphertext_hex, 'hex');
    ct[0] ^= 0x01;
    tamperedCt.crypto.ciphertext_hex = ct.toString('hex');
    await expect(decryptAegisPqKeystore(tamperedCt, passphrase)).rejects.toThrow(
      /Invalid password or corrupted keystore/
    );

    // Fingerprint tamper rejection
    const tamperedFp: any = JSON.parse(JSON.stringify(ks));
    tamperedFp.public.fingerprint_sha256 = '00'.repeat(32);
    expect(() => validateAegisPqKeystore(tamperedFp)).toThrow(/fingerprint_sha256/);

    // Vault persists only ciphertext + public metadata (no plaintext seed)
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    expect(vault.loadKeystore()).toBeNull();
    vault.saveKeystore(ks);
    const raw = storage.getItem(AEGIS_KEYSTORE_STORAGE_KEY)!;
    expect(raw).not.toContain(hexOf(masterSeed));
    expect(raw).not.toContain(passphrase);
    expect(JSON.parse(raw)).toEqual(ks);
    expect(vault.loadKeystore()).toEqual(ks);
    vault.clear();
    expect(vault.loadKeystore()).toBeNull();
  }, 30000);

  it('enforces commit-before-sign and monotonic 4-slot leaf anti-reuse with real WASM', async () => {
    const realWasm = await loadAegisWasm(REAL_WASM_PATH);
    let signCalls = 0;
    let verifyCalls = 0;
    const spyWasm: AegisWasmLike = {
      computeXmssRoot: (p) => realWasm.computeXmssRoot(p),
      msgHash: (p) => realWasm.msgHash(p),
      signWots: (p) => {
        signCalls++;
        return realWasm.signWots(p);
      },
      verifyWots: (p) => {
        verifyCalls++;
        return realWasm.verifyWots(p);
      },
    };

    const masterSeed = u8(0x66);
    const pkSeed = u8(0x77);
    const passphrase = 'commit-before-sign-pass';
    const height = 4; // 16 leaves, 4 per slot
    const ks = await createAegisPqKeystore({
      masterSeed,
      pkSeed,
      height,
      passphrase,
      wasm: spyWasm,
    });
    expect(signCalls).toBe(0);

    const events: string[] = [];
    let committed: AegisPqKeystoreV1 | null = null;
    const message = {
      workchain: 0,
      contractAddr: u8(0x33),
      networkId: -239,
      validUntil: 1_766_260_000,
      payloadHash: u8(0x44),
    };

    const first = await signWithAegisPqKeystore({
      keystore: ks,
      passphrase,
      slot: 0,
      message,
      wasm: spyWasm,
      commit: async (updated) => {
        events.push('commit');
        // Commit MUST happen before any WASM signing call.
        expect(signCalls).toBe(0);
        expect(updated.crypto.salt_hex).not.toBe(ks.crypto.salt_hex);
        expect(updated.crypto.iv_hex).not.toBe(ks.crypto.iv_hex);
        expect(updated.public.slots[0].next_leaf).toBe(1);
        expect(updated.public.slots[0].bitmap).toBe('0x0000000000000001');
        const dec = await decryptAegisPqKeystore(updated, passphrase);
        expect(dec.masterSeedHex).toBe(hexOf(masterSeed));
        dec.masterSeed.fill(0);
        committed = updated;
      },
    });
    expect(events).toEqual(['commit']);
    expect(signCalls).toBe(1);
    expect(verifyCalls).toBe(1);
    expect(committed).toEqual(first.keystore);
    expect(first.reservation).toEqual({ slot: 0, slotOffset: 0, leafIdx: 0 });
    expect(first.msgHash).toEqual(
      spyWasm.msgHash!({
        workchain: 0,
        contractAddr: u8(0x33),
        networkId: -239,
        leafIdx: 0,
        validUntil: 1_766_260_000,
        payloadHash: u8(0x44),
      })
    );
    expect(
      await verifyAegisPqSignature({
        keystore: first.keystore,
        msgHash: first.msgHash,
        leafIdx: first.reservation.leafIdx,
        signature: first.signature,
        wasm: spyWasm,
      })
    ).toBe(true);
    const tamperedMsg = new Uint8Array(first.msgHash);
    tamperedMsg[0] ^= 0x01;
    expect(
      await verifyAegisPqSignature({
        keystore: first.keystore,
        msgHash: tamperedMsg,
        leafIdx: first.reservation.leafIdx,
        signature: first.signature,
        wasm: spyWasm,
      })
    ).toBe(false);

    // Second signature uses the next monotonic leaf, never reuses leaf 0
    const second = await signWithAegisPqKeystore({
      keystore: first.keystore,
      passphrase,
      slot: 0,
      msgHash: new Uint8Array(32).fill(0x99),
      validUntil: 1_766_260_100,
      wasm: spyWasm,
      commit: async (updated) => {
        events.push('commit-2');
        expect(updated.public.slots[0].next_leaf).toBe(2);
        expect(updated.public.slots[0].bitmap).toBe('0x0000000000000003');
      },
    });
    expect(events).toEqual(['commit', 'commit-2']);
    expect(second.reservation).toEqual({ slot: 0, slotOffset: 1, leafIdx: 1 });
    expect(wasmBytesToHex(first.signature.signature)).not.toBe(
      wasmBytesToHex(second.signature.signature)
    );
    expect(
      await verifyAegisPqSignature({
        keystore: second.keystore,
        msgHash: second.msgHash,
        leafIdx: second.reservation.leafIdx,
        signature: second.signature,
        wasm: spyWasm,
      })
    ).toBe(true);

    // Explicit reuse of leaf 0 is rejected before commit/sign
    const callsBeforeReuse = signCalls;
    let commitOnReuse = false;
    await expect(
      signWithAegisPqKeystore({
        keystore: second.keystore,
        passphrase,
        leafIdx: 0,
        msgHash: new Uint8Array(32).fill(0xaa),
        validUntil: 1_766_260_100,
        wasm: spyWasm,
        commit: async () => {
          commitOnReuse = true;
        },
      })
    ).rejects.toBeInstanceOf(LeafReuseError);
    expect(commitOnReuse).toBe(false);
    expect(signCalls).toBe(callsBeforeReuse);

    // Explicit leaf wrong slot mismatch
    await expect(
      signWithAegisPqKeystore({
        keystore: second.keystore,
        passphrase,
        slot: 0,
        leafIdx: 5, // belongs to slot 1 for height 4
        msgHash: new Uint8Array(32).fill(0xaa),
        validUntil: 1_766_260_100,
        wasm: spyWasm,
        commit: async () => undefined,
      })
    ).rejects.toThrow(/belongs to slot 1/);

    // Commit failure -> no signature is ever produced (leaf remains unused)
    const callsBeforeFailedCommit = signCalls;
    await expect(
      signWithAegisPqKeystore({
        keystore: second.keystore,
        passphrase,
        slot: 0,
        msgHash: new Uint8Array(32).fill(0xbb),
        validUntil: 1_766_260_100,
        wasm: spyWasm,
        commit: async () => {
          throw new Error('disk full');
        },
      })
    ).rejects.toThrow(/disk full/);
    expect(signCalls).toBe(callsBeforeFailedCommit);
    expect(second.keystore.public.slots[0].next_leaf).toBe(2);

    // Exhaust slot 0 (offsets 2 and 3), then refuse further leaves
    let current = second.keystore;
    for (const expectedOffset of [2, 3]) {
      const res = await signWithAegisPqKeystore({
        keystore: current,
        passphrase,
        slot: 0,
        msgHash: new Uint8Array(32).fill(0xc0 + expectedOffset),
        validUntil: 1_766_260_100,
        wasm: spyWasm,
        commit: async () => undefined,
      });
      expect(res.reservation).toEqual({ slot: 0, slotOffset: expectedOffset, leafIdx: expectedOffset });
      current = res.keystore;
    }
    expect(current.public.slots[0].next_leaf).toBe(4);
    const callsBeforeExhaust = signCalls;
    let commitOnExhaust = false;
    await expect(
      signWithAegisPqKeystore({
        keystore: current,
        passphrase,
        slot: 0,
        msgHash: new Uint8Array(32).fill(0xdd),
        validUntil: 1_766_260_100,
        wasm: spyWasm,
        commit: async () => {
          commitOnExhaust = true;
        },
      })
    ).rejects.toBeInstanceOf(LeafExhaustedError);
    expect(commitOnExhaust).toBe(false);
    expect(signCalls).toBe(callsBeforeExhaust);

    // Slot 1 starts at global leafIdx = 1 * slot_capacity (4)
    const slot1 = await signWithAegisPqKeystore({
      keystore: current,
      passphrase,
      slot: 1,
      msgHash: new Uint8Array(32).fill(0xee),
      validUntil: 1_766_260_100,
      wasm: spyWasm,
      commit: async () => undefined,
    });
    expect(slot1.reservation).toEqual({ slot: 1, slotOffset: 0, leafIdx: 4 });

    // Missing commit callback is refused
    await expect(
      signWithAegisPqKeystore({
        keystore: ks,
        passphrase,
        slot: 0,
        msgHash: new Uint8Array(32).fill(0x12),
        validUntil: 1_766_260_100,
        wasm: spyWasm,
        commit: undefined as any,
      })
    ).rejects.toThrow(/commit callback/);
  }, 60000);

  it('AUD2-C1 reconciles committed vault state after post-commit WASM/sign/verify failures and refuses consumed leaves', async () => {
    const realWasm = await loadAegisWasm(REAL_WASM_PATH);
    const wrapWasm = (overrides: Partial<AegisWasmLike>): AegisWasmLike => ({
      computeXmssRoot: (p) => realWasm.computeXmssRoot(p),
      msgHash: (p) => realWasm.msgHash!(p),
      signWots: (p) => realWasm.signWots(p),
      verifyWots: (p) => realWasm.verifyWots(p),
      ...overrides,
    });
    const passphrase = 'c1-failure-reconcile-pass';
    const message = {
      workchain: 0,
      contractAddr: u8(0x44),
      networkId: -239,
      validUntil: 1_766_260_000,
      payloadHash: u8(0x55),
    };

    // (a) Post-commit failure: WASM signWots throws after the vault commit.
    const ks = await createAegisPqKeystore({
      masterSeed: u8(0x12),
      pkSeed: u8(0x34),
      height: 4,
      passphrase,
      wasm: realWasm,
    });
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    vault.saveKeystore(ks);
    let signAttempts = 0;
    let caught: unknown = null;
    try {
      await signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: ks,
        passphrase,
        slot: 0,
        message,
        wasm: wrapWasm({
          signWots: () => {
            signAttempts++;
            throw new Error('simulated post-commit signWots failure');
          },
        }),
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).toMatch(/simulated post-commit/);
    const committed = extractCommittedKeystoreFromError(caught);
    expect(committed).not.toBeNull();
    expect(committed!.public.slots[0].next_leaf).toBe(1);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(1);
    expect(signAttempts).toBe(1);

    // Stale in-memory snapshot (pre-commit) is refused before any signing:
    // the consumed leaf 0 can never be signed again.
    let staleSignAttempts = 0;
    let staleErr: unknown = null;
    try {
      await signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: ks,
        passphrase,
        slot: 0,
        message,
        wasm: wrapWasm({
          signWots: (p) => {
            staleSignAttempts++;
            return realWasm.signWots(p);
          },
        }),
      });
    } catch (err) {
      staleErr = err;
    }
    expect(staleErr).toBeInstanceOf(StaleKeystoreError);
    expect((staleErr as StaleKeystoreError).currentKeystore?.public.slots[0].next_leaf).toBe(1);
    expect(staleSignAttempts).toBe(0);
    await expect(
      reserveNextAegisPqKeystoreLeaf({
        vault,
        expectedKeystore: ks,
        passphrase,
        slot: 0,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    const reserved = await reserveNextAegisPqKeystoreLeaf({
      vault,
      expectedKeystore: committed!,
      passphrase,
      slot: 0,
    });
    expect(reserved.reservation).toEqual({ slot: 0, slotOffset: 1, leafIdx: 1 });
    expect(reserved.keystore.public.slots[0].next_leaf).toBe(2);

    // (b) Post-commit verify failure: self-verify returns false after commit.
    const ks2 = await createAegisPqKeystore({
      masterSeed: u8(0x13),
      pkSeed: u8(0x35),
      height: 4,
      passphrase,
      wasm: realWasm,
    });
    const vault2 = new AegisPqKeystoreVault(new MemoryStorage(), AEGIS_KEYSTORE_STORAGE_KEY);
    vault2.saveKeystore(ks2);
    let verifyCaught: unknown = null;
    try {
      await signWithAegisPqKeystoreFromVault({
        vault: vault2,
        expectedKeystore: ks2,
        passphrase,
        slot: 0,
        message,
        wasm: wrapWasm({ verifyWots: () => false }),
      });
    } catch (err) {
      verifyCaught = err;
    }
    expect((verifyCaught as Error).message).toMatch(/self-verification/);
    const committed2 = extractCommittedKeystoreFromError(verifyCaught);
    expect(committed2).not.toBeNull();
    expect(committed2!.public.slots[0].next_leaf).toBe(1);
    expect(vault2.loadKeystore()!.public.slots[0].next_leaf).toBe(1);
    // Next reservation strictly uses leaf 1 (never reuses consumed leaf 0).
    const next = await signWithAegisPqKeystoreFromVault({
      vault: vault2,
      expectedKeystore: committed2!,
      passphrase,
      slot: 0,
      message,
      wasm: realWasm,
    });
    expect(next.reservation).toEqual({ slot: 0, slotOffset: 1, leafIdx: 1 });
    expect(next.keystore.public.slots[0].next_leaf).toBe(2);

    // (c) Post-sign external verification false/throwing path (main.ts behaviour):
    // the successful sign already committed leaf 1; a stale pre-sign snapshot
    // is refused instead of signing leaf 1 twice.
    const ks3 = await createAegisPqKeystore({
      masterSeed: u8(0x14),
      pkSeed: u8(0x36),
      height: 4,
      passphrase,
      wasm: realWasm,
    });
    const vault3 = new AegisPqKeystoreVault(new MemoryStorage(), AEGIS_KEYSTORE_STORAGE_KEY);
    vault3.saveKeystore(ks3);
    const signed3 = await signWithAegisPqKeystoreFromVault({
      vault: vault3,
      expectedKeystore: ks3,
      passphrase,
      slot: 0,
      message,
      wasm: realWasm,
    });
    const tampered = new Uint8Array(signed3.msgHash);
    tampered[0] ^= 0x01;
    expect(
      await verifyAegisPqSignature({
        keystore: signed3.keystore,
        msgHash: tampered,
        leafIdx: signed3.reservation.leafIdx,
        signature: signed3.signature,
        wasm: realWasm,
      })
    ).toBe(false);
    expect(signed3.keystore.public.slots[0].next_leaf).toBe(1);
    await expect(
      signWithAegisPqKeystoreFromVault({
        vault: vault3,
        expectedKeystore: ks3,
        passphrase,
        slot: 0,
        message,
        wasm: realWasm,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    const signedAfter = await signWithAegisPqKeystoreFromVault({
      vault: vault3,
      expectedKeystore: signed3.keystore,
      passphrase,
      slot: 0,
      message,
      wasm: realWasm,
    });
    expect(signedAfter.reservation.leafIdx).toBe(1);

    // main.ts must keep the single vault source of truth and reconcile on all
    // post-commit paths; no independent tracker reservation path remains.
    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(mainSrc).toContain('signWithAegisPqKeystoreFromVault');
    expect(mainSrc).toContain('reconcileKeystoreFromVault();');
    expect(mainSrc).not.toMatch(/\.reserveNextLeaf\s*\(/);
  }, 90000);

  it('AUD2-C1 cross-tab Web Lock serializes concurrent signers and stale tab cannot reuse a leaf', async () => {
    const realWasm = await loadAegisWasm(REAL_WASM_PATH);
    const passphrase = 'c1-cross-tab-lock-pass';
    const ks = await createAegisPqKeystore({
      masterSeed: u8(0x21),
      pkSeed: u8(0x43),
      height: 4,
      passphrase,
      wasm: realWasm,
    });
    const vault = new AegisPqKeystoreVault(new MemoryStorage(), AEGIS_KEYSTORE_STORAGE_KEY);
    vault.saveKeystore(ks);
    // Both tabs unlocked before either signs: identical in-memory snapshots.
    const tabASnapshot = vault.loadKeystore()!;
    const tabBSnapshot = vault.loadKeystore()!;
    const lockCalls: string[] = [];
    let tail: Promise<unknown> = Promise.resolve();
    const lockManager = {
      request<T>(name: string, cb: () => T | Promise<T>): Promise<T> {
        lockCalls.push(name);
        const run = tail.then(
          () => cb(),
          () => cb()
        );
        tail = run.then(
          () => undefined,
          () => undefined
        );
        return run;
      },
    };
    const messageFor = (payload: number) => ({
      workchain: 0,
      contractAddr: u8(0x44),
      networkId: -239,
      validUntil: 1_766_260_000,
      payloadHash: u8(payload),
    });
    const results = await Promise.allSettled([
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: tabASnapshot,
        passphrase,
        slot: 0,
        message: messageFor(0x61),
        wasm: realWasm,
        lockManager,
      }),
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: tabBSnapshot,
        passphrase,
        slot: 0,
        message: messageFor(0x62),
        wasm: realWasm,
        lockManager,
      }),
    ]);
    expect(lockCalls).toEqual([AEGIS_KEYSTORE_LOCK_NAME, AEGIS_KEYSTORE_LOCK_NAME]);
    const fulfilled = results.filter(
      (r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof signWithAegisPqKeystoreFromVault>>> =>
        r.status === 'fulfilled'
    );
    const rejected = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(fulfilled[0].value.reservation.leafIdx).toBe(0);
    expect(rejected[0].reason).toBeInstanceOf(StaleKeystoreError);
    const refreshed = (rejected[0].reason as StaleKeystoreError).currentKeystore;
    expect(refreshed?.public.slots[0].next_leaf).toBe(1);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(1);

    // The stale tab retries using the reconciled vault snapshot and receives
    // leaf 1, never leaf 0.
    const retried = await signWithAegisPqKeystoreFromVault({
      vault,
      expectedKeystore: refreshed!,
      passphrase,
      slot: 0,
      message: messageFor(0x63),
      wasm: realWasm,
      lockManager,
    });
    expect(retried.reservation).toEqual({ slot: 0, slotOffset: 1, leafIdx: 1 });
    expect(retried.keystore.public.slots[0].next_leaf).toBe(2);
    // Mirror UI leaf tracker state from the committed keystore without divergence.
    const tracker = new FourSlotLeafTracker({
      height: retried.keystore.public.height,
      initialState: makeFourSlotLeafState(
        retried.keystore.public.height,
        retried.keystore.public.slots.map((s) => s.next_leaf) as [number, number, number, number]
      ),
    });
    expect(tracker.getNextLeafIndex(0)).toBe(2);
  }, 60000);

  it('supports generateAegisPqKeystore with fresh CSPRNG seeds', async () => {
    const wasm = await loadAegisWasm(REAL_WASM_PATH);
    const ks = await generateAegisPqKeystore({
      height: 2,
      passphrase: 'gen-pass',
      wasm,
    });
    expect(validateAegisPqKeystore(ks)).toEqual(ks);
    expect(ks.public.root_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(ks.public.slots[0].capacity).toBe(1);
    const dec = await decryptAegisPqKeystore(ks, 'gen-pass');
    expect(dec.masterSeed).toHaveLength(32);
    expect(dec.masterSeedHex).toBe(hexOf(dec.masterSeed));
    // Public root must equal the WASM root derived from the decrypted seed
    const rootFromSeed = await computeAegisPqXmssRoot({
      masterSeed: dec.masterSeed,
      pkSeed: Buffer.from(ks.public.pk_seed_hex, 'hex'),
      height: 2,
      wasm,
    });
    expect(hexOf(rootFromSeed)).toBe(ks.public.root_hex);
    // Public metadata factory matches
    expect(
      computeAegisKeystoreFingerprint(ks.public.root_hex, ks.public.pk_seed_hex, 2)
    ).toBe(ks.public.fingerprint_sha256);
    dec.masterSeed.fill(0);
  }, 20000);
});

// ============================================================
// H-8 — Off-chain relayer/liquidator parity fixes
// ============================================================

describe('H-8 Relayer Aggregator Hardening', () => {
  const nowTs = 1_766_260_000;
  const q = (
    sourceId: string,
    priceWad: bigint,
    sampleTs = nowTs - 1,
    sigmaWad = wad(0.001)
  ): PriceQuote => ({ sourceId, priceWad, sigmaWad, sampleTs });

  it('defaults minSources to 3 and requires 3 fresh sources without explicit override', () => {
    expect(() =>
      aggregateFeed(FEED_IDS.TON, [q('a', wad(5.0)), q('b', wad(5.0))], { nowTs })
    ).toThrow(/insufficient fresh quotes \(2 < 3\)/);

    const agg = aggregateFeed(
      FEED_IDS.TON,
      [q('a', wad(5.0)), q('b', wad(5.0)), q('c', wad(5.0))],
      { nowTs }
    );
    expect(agg.usedSources).toBe(3);
    expect(agg.medianPriceWad).toBe(wad(5.0));

    expect(() =>
      aggregateFeed(FEED_IDS.TON, [q('a', wad(5.0))], { nowTs, minSources: 1.5 })
    ).toThrow(/invalid aggregator bounds/);
    expect(() =>
      aggregateFeed(FEED_IDS.TON, [q('a', wad(5.0))], { nowTs, minSources: 0 })
    ).toThrow(/invalid aggregator bounds/);
  });

  it('rejects 2-source divergence even when caller explicitly sets minSources=2', () => {
    expect(() =>
      aggregateFeed(
        FEED_IDS.TON,
        [q('a', wad(5.0)), q('b', wad(5.5))],
        { nowTs, minSources: 2 }
      )
    ).toThrow(/2-source price divergence|insufficient inlier/);

    expect(() =>
      aggregateFeed(
        FEED_IDS.TON,
        [q('a', wad(5.0)), q('b', wad(50.0))],
        { nowTs, minSources: 2 }
      )
    ).toThrow(/2-source price divergence|insufficient inlier/);

    // Tightly agreeing 2-source pair remains usable (explicit opt-in only)
    const agg = aggregateFeed(
      FEED_IDS.TON,
      [q('a', wad(5.0)), q('b', wad(5.001))],
      { nowTs, minSources: 2 }
    );
    expect(agg.usedSources).toBe(2);
    expect(agg.medianPriceWad).toBe(wad(5.0005));
  });

  it('rejects duplicate, non-finite, non-positive, stale and future-skewed sources', () => {
    const quotes: PriceQuote[] = [
      q('ok-1', wad(5.0)),
      q('ok-2', wad(5.0), nowTs - 2),
      q('ok-3', wad(5.0), nowTs - 3),
      q('OK-1', wad(500.0)), // case-insensitive duplicate of ok-1
      q('zero', 0n),
      q('negative', -1n),
      q('neg-sigma', wad(5.0), nowTs - 1, -1n),
      q('nan-ts', wad(5.0), Number.NaN),
      q('inf-ts', wad(5.0), Number.POSITIVE_INFINITY),
      q('frac-ts', wad(5.0), nowTs - 1.5),
      q('neg-ts', wad(5.0), -1),
      q('stale', wad(5.0), nowTs - 61),
      q('future', wad(5.0), nowTs + 6),
      q('', wad(100.0)),
    ];
    const agg = aggregateFeed(FEED_IDS.TON, quotes, { nowTs });
    expect(agg.usedSources).toBe(3);
    expect(agg.medianPriceWad).toBe(wad(5.0));
    for (const bad of [
      'OK-1',
      'zero',
      'negative',
      'neg-sigma',
      'nan-ts',
      'inf-ts',
      'frac-ts',
      'neg-ts',
      'stale',
      'future',
      '',
    ]) {
      expect(agg.rejectedSources).toContain(bad);
    }

    // Non-bigint price/sigma and malformed quote entries are rejected
    const malformed = aggregateFeed(
      FEED_IDS.TON,
      [
        q('ok-1', wad(5.0)),
        q('ok-2', wad(5.0)),
        q('ok-3', wad(5.0)),
        { sourceId: 'str-price', priceWad: '5', sigmaWad: 0n, sampleTs: nowTs } as any,
        { sourceId: 'zero-sigma-ok', priceWad: wad(5.0), sigmaWad: 0n, sampleTs: nowTs },
      ],
      { nowTs }
    );
    expect(malformed.usedSources).toBe(4);
    expect(malformed.rejectedSources).toContain('str-price');

    expect(() =>
      aggregateFeed(
        FEED_IDS.TON,
        [q('a', 0n), q('b', -1n), q('c', wad(5.0), nowTs - 100)],
        { nowTs }
      )
    ).toThrow(/insufficient fresh quotes/);
  });
});

describe('H-8 Epoch Builder Strict Encoding & Canonical Coverage', () => {
  const nowTs = 1_766_260_000;
  const mkFeed = (feedId: number, price = 5n * WAD, sampleTs = nowTs - 1) => ({
    feedId,
    symbol: `F${feedId}`,
    medianPriceWad: price,
    sigmaMadWad: 10_000_000_000_000_000n,
    sigma0Wad: 10_000_000_000_000_000n,
    sampleTs,
    usedSources: 3,
    rejectedSources: [],
    pColLowWad: price,
    pDebtHighWad: price,
    relativeSpreadWad: 0n,
  });

  it('rejects out-of-range / sentinel feedId, u16, u32 and u64 with no silent truncation', () => {
    const baseLeaf = { feedId: 0, priceWad: wad(1.0), sigmaWad: 0n, sampleTs: nowTs };
    expect(() => hashOracleLeaf({ ...baseLeaf, feedId: 0xffff })).toThrow(/0xffff/);
    expect(() => hashOracleLeaf({ ...baseLeaf, feedId: 0x10000 })).toThrow(/feedId/);
    expect(() => hashOracleLeaf({ ...baseLeaf, feedId: -1 })).toThrow(/feedId/);
    expect(() => hashOracleLeaf({ ...baseLeaf, feedId: 1.5 })).toThrow(/feedId/);
    expect(() => hashOracleLeaf({ ...baseLeaf, feedId: Number.NaN })).toThrow(/feedId/);

    // u32 must not be silently masked with >>> 0
    expect(() => hashOracleLeaf({ ...baseLeaf, sampleTs: 2 ** 32 })).toThrow(/sampleTs/);
    expect(() => hashOracleLeaf({ ...baseLeaf, sampleTs: 2 ** 32 + 5 })).toThrow(/sampleTs/);
    expect(() => hashOracleLeaf({ ...baseLeaf, sampleTs: -1 })).toThrow(/sampleTs/);
    expect(() => hashOracleLeaf({ ...baseLeaf, sampleTs: 1.5 })).toThrow(/sampleTs/);
    expect(() => hashOracleLeaf({ ...baseLeaf, sampleTs: Number.NaN })).toThrow(/sampleTs/);

    // u128 strict checks
    expect(() => hashOracleLeaf({ ...baseLeaf, priceWad: 1n << 128n })).toThrow(/u128/);
    expect(() => hashOracleLeaf({ ...baseLeaf, priceWad: -1n })).toThrow(/u128/);
    expect(() => hashOracleLeaf({ ...baseLeaf, priceWad: '1' as any })).toThrow(/bigint/);
    expect(() => hashOracleLeaf({ ...baseLeaf, sigmaWad: 1n << 128n })).toThrow(/u128/);

    // u64 epochId + u32 epochTs
    const root = Buffer.alloc(32, 0xab);
    expect(() => hashOracleEpochPayload(1n << 64n, nowTs, root)).toThrow(/epochId/);
    expect(() => hashOracleEpochPayload(-1n, nowTs, root)).toThrow(/epochId/);
    expect(() => hashOracleEpochPayload(1 as any, nowTs, root)).toThrow(/epochId/);
    expect(() => hashOracleEpochPayload(1n, 2 ** 32, root)).toThrow(/epochTs/);
    expect(() => hashOracleEpochPayload(1n, -1, root)).toThrow(/epochTs/);
    expect(() => hashOracleEpochPayload(1n, 1.5, root)).toThrow(/epochTs/);
    expect(() => hashOracleEpochPayload(1n, nowTs, Buffer.alloc(31))).toThrow(/32-byte/);

    // Valid boundaries accepted
    expect(hashOracleLeaf({ ...baseLeaf, feedId: 0xfffe, sampleTs: 0xffffffff })).toHaveLength(32);
    expect(hashOracleEpochPayload((1n << 64n) - 1n, 0xffffffff, root)).toHaveLength(32);
  });

  it('rejects duplicate feeds and enforces canonical market feed coverage by default', () => {
    // Corpus still works for non-canonical leaf sets
    const subsetTree = new OracleMerkleTree([
      { feedId: 0, priceWad: wad(1.0), sigmaWad: 0n, sampleTs: nowTs },
      { feedId: 1, priceWad: wad(1.0), sigmaWad: 0n, sampleTs: nowTs },
      { feedId: 2, priceWad: wad(1.0), sigmaWad: 0n, sampleTs: nowTs },
    ]);
    expect(subsetTree.root).toHaveLength(32);
    expect(OracleMerkleTree.verifyProof(subsetTree.proofForFeed(2), subsetTree.root)).toBe(true);

    expect(() => new OracleMerkleTree([mkFeed(0xffff) as any])).toThrow(/0xffff/);
    expect(() =>
      new OracleMerkleTree([
        { feedId: 0, priceWad: wad(1.0), sigmaWad: 0n, sampleTs: nowTs },
        { feedId: 0, priceWad: wad(2.0), sigmaWad: 0n, sampleTs: nowTs },
      ])
    ).toThrow(/Duplicate oracle feedId/);
    expect(() =>
      new OracleMerkleTree([{ feedId: 1.5, priceWad: wad(1.0), sigmaWad: 0n, sampleTs: nowTs }])
    ).toThrow(/feedId/);
    expect(() =>
      new OracleMerkleTree([
        { feedId: 0, priceWad: wad(1.0), sigmaWad: 0n, sampleTs: 2 ** 32 },
      ])
    ).toThrow(/sampleTs/);

    // Default canonical coverage: must include feeds 0, 1 and 2
    expect(() =>
      buildEpochBundle(42n, nowTs, [mkFeed(0), mkFeed(1)])
    ).toThrow(/Missing required oracle feedId: 2/);
    expect(() =>
      buildEpochBundle(42n, nowTs, [mkFeed(1), mkFeed(2)])
    ).toThrow(/Missing required oracle feedId: 0/);
    expect(() =>
      buildEpochBundle(42n, nowTs, [mkFeed(0), mkFeed(1), mkFeed(1)])
    ).toThrow(/Duplicate oracle feedId: 1/);

    // Default canonical bundle succeeds and all proofs verify
    const bundle = buildEpochBundle(42n, nowTs, [
      mkFeed(2),
      mkFeed(0),
      mkFeed(1),
    ]);
    expect(bundle.leaves.map((l) => l.feedId)).toEqual([0, 1, 2]);
    expect(bundle.proofsByFeed.size).toBe(3);
    for (const id of [0, 1, 2]) {
      expect(
        OracleMerkleTree.verifyProof(bundle.proofsByFeed.get(id)!, bundle.root)
      ).toBe(true);
    }

    // Explicit requiredFeedIds cannot omit any canonical feed 0, 1, 2
    expect(() =>
      buildEpochBundle(7n, nowTs, [mkFeed(0), mkFeed(1)], {
        requiredFeedIds: [0, 1],
      })
    ).toThrow(/requiredFeedIds must include canonical feedId 2/);
    // Explicit override including all canonical feeds remains valid
    const scoped = buildEpochBundle(7n, nowTs, [mkFeed(0), mkFeed(1), mkFeed(2)], {
      requiredFeedIds: [0, 1, 2],
    });
    expect(scoped.leaves.map((l) => l.feedId)).toEqual([0, 1, 2]);
    expect(
      OracleMerkleTree.verifyProof(scoped.proofsByFeed.get(1)!, scoped.root)
    ).toBe(true);

    // Invalid epoch id / timestamp rejected before encoding
    expect(() =>
      buildEpochBundle(1n << 64n, nowTs, [mkFeed(0), mkFeed(1), mkFeed(2)])
    ).toThrow(/epochId/);
    expect(() =>
      buildEpochBundle(42n, 2 ** 32, [mkFeed(0), mkFeed(1), mkFeed(2)])
    ).toThrow(/epochTs/);
    expect(() =>
      buildEpochBundle(42n, nowTs, [mkFeed(0), mkFeed(1), mkFeed(2)], {
        requiredFeedIds: [0, 0],
      })
    ).toThrow(/Duplicate required oracle feedId/);
  });
});

describe('H-8 Liquidator Scanner On-Chain Parity', () => {
  const nowTs = 1_766_260_000;
  const S = 1_000_000n;
  const colFeed = {
    feedId: 0,
    priceWad: wad(5.0),
    sigma0Wad: 0n,
    sampleTs: nowTs - 5,
  };
  const loanFeed = {
    feedId: 1,
    priceWad: wad(1.0),
    sigma0Wad: 0n,
    sampleTs: nowTs - 5,
  };
  const poolBase = (overrides: Partial<Parameters<typeof scanPosition>[1]> = {}) => ({
    marketId: 0,
    cTotal: 200n * 10n ** 9n,
    cShares: 200n * 10n ** 9n * S,
    bTotal: 1000n * 10n ** 6n,
    bShares: 1000n * 10n ** 6n * S,
    sTotal: 0n,
    sShares: 0n,
    rReserve: 0n,
    badDebtSocialized: 0n,
    haltedInsolvent: false,
    paused: false,
    ...overrides,
  });

  it('uses effectiveColShares = colShares + pendingWdCol for HF/LIF and caps seizure at colShares', () => {
    // Actual 60 TON collateral + 60 TON pending withdrawal, $300 debt:
    // actual HF = 60*5*0.77/300 = 0.77 (liquidatable), effective HF = 1.54 (healthy).
    const actualShares = 60n * 10n ** 9n * S;
    const pendingShares = 60n * 10n ** 9n * S;
    const debtShares = 300n * 10n ** 6n * S;
    const healthyWithPending = scanPosition(
      MARKET_TON_USDT,
      poolBase(),
      {
        marketId: 0,
        owner: 'UQWithPending',
        colShares: actualShares,
        supShares: 0n,
        debtShares,
        pendingWdCol: pendingShares,
        pendingWdSup: 0n,
      },
      colFeed,
      loanFeed,
      nowTs
    );
    const liquidatableActualOnly = scanPosition(
      MARKET_TON_USDT,
      poolBase(),
      {
        marketId: 0,
        owner: 'UQWithoutPending',
        colShares: actualShares,
        supShares: 0n,
        debtShares,
        pendingWdCol: 0n,
        pendingWdSup: 0n,
      },
      colFeed,
      loanFeed,
      nowTs
    );
    expect(healthyWithPending.colFreeAmt).toBe(
      toAssetsFloor(actualShares, poolBase().cTotal, poolBase().cShares)
    );
    expect(healthyWithPending.effectiveColAmt).toBe(
      toAssetsFloor(actualShares + pendingShares, poolBase().cTotal, poolBase().cShares)
    );
    expect(healthyWithPending.effectiveColAmt).toBeGreaterThan(healthyWithPending.colFreeAmt);
    expect(healthyWithPending.healthFactorWad).toBeGreaterThan(WAD);
    expect(healthyWithPending.isLiquidatable).toBe(false);

    const expectedActualHf = muldiv(
      muldiv(
        valueInWad(liquidatableActualOnly.colValueUsdWad > 0n ? liquidatableActualOnly.effectiveColAmt : 0n, wad(5.0), 9),
        MARKET_TON_USDT.lltvWad,
        WAD
      ),
      WAD,
      liquidatableActualOnly.debtValueUsdWad
    );
    expect(liquidatableActualOnly.isLiquidatable).toBe(true);
    expect(liquidatableActualOnly.healthFactorWad).toBe(expectedActualHf);
    expect(liquidatableActualOnly.healthFactorWad).toBeLessThan(WAD);
    expect(liquidatableActualOnly.lifWad).toBe(
      computeDynamicLif(MARKET_TON_USDT, liquidatableActualOnly.healthFactorWad).lifWad
    );

    // Seizure cap: 20 TON actual + 100 TON pending, $470 debt => effective HF ~0.98
    // (liquidatable) but seized shares/amount must never exceed actual colShares.
    const smallActualShares = 20n * 10n ** 9n * S;
    const largePendingShares = 100n * 10n ** 9n * S;
    const largeDebtShares = 470n * 10n ** 6n * S;
    const pool = poolBase();
    const capped = scanPosition(
      MARKET_TON_USDT,
      pool,
      {
        marketId: 0,
        owner: 'UQCapped',
        colShares: smallActualShares,
        supShares: 0n,
        debtShares: largeDebtShares,
        pendingWdCol: largePendingShares,
        pendingWdSup: 0n,
      },
      colFeed,
      loanFeed,
      nowTs
    );
    const effectiveColAmt = toAssetsFloor(
      smallActualShares + largePendingShares,
      pool.cTotal,
      pool.cShares
    );
    const actualColAmt = toAssetsFloor(smallActualShares, pool.cTotal, pool.cShares);
    const debtAmt = toAssetsCeil(largeDebtShares, pool.bTotal, pool.bShares);
    const colVal = valueInWad(effectiveColAmt, wad(5.0), 9);
    const debtVal = valueInWad(debtAmt, wad(1.0), 6);
    const expectedHf = muldiv(
      muldiv(colVal, MARKET_TON_USDT.lltvWad, WAD),
      WAD,
      debtVal
    );
    expect(capped.effectiveColAmt).toBe(effectiveColAmt);
    expect(capped.colFreeAmt).toBe(actualColAmt);
    expect(capped.debtAmt).toBe(debtAmt);
    expect(capped.healthFactorWad).toBe(expectedHf);
    expect(capped.healthFactorWad).toBeLessThan(WAD);
    expect(capped.isLiquidatable).toBe(true);
    expect(capped.isZombieLiquidation).toBe(false);
    // Hard cap: seized shares <= colShares and seized assets <= actual collateral
    expect(capped.seizeShares).toBeLessThanOrEqual(smallActualShares);
    expect(capped.seizeShares).toBe(smallActualShares);
    expect(capped.seizeAmountColUnits).toBeLessThanOrEqual(actualColAmt);
    expect(capped.seizeAmountColUnits).toBe(actualColAmt);
    // Repay must be capped by actual collateral value, never effective pending col
    const actualColVal = valueInWad(actualColAmt, wad(5.0), 9);
    const lifWad = computeDynamicLif(MARKET_TON_USDT, expectedHf).lifWad;
    const maxDebtPaidByActualCol = muldivC(
      muldiv(actualColVal, WAD, lifWad),
      10n ** 6n,
      wad(1.0)
    );
    expect(capped.repayAmountLoanUnits).toBeLessThanOrEqual(maxDebtPaidByActualCol);
    expect(capped.repayAmountLoanUnits).toBeLessThan(debtAmt);
    // Pending withdrawal collateral is still present, so the on-chain bad-debt
    // shield must NOT socialize the remaining debt shares yet.
    expect(capped.badDebtShares).toBe(0n);
  });

  it('supports the zombie 0-collateral debt liquidation branch', () => {
    const debtShares = 250n * 10n ** 6n * S;
    const zombie = scanPosition(
      MARKET_TON_USDT,
      poolBase(),
      {
        marketId: 0,
        owner: 'UQZombie',
        colShares: 0n,
        supShares: 0n,
        debtShares,
        pendingWdCol: 0n,
        pendingWdSup: 0n,
      },
      colFeed,
      loanFeed,
      nowTs
    );
    expect(zombie.effectiveColAmt).toBe(0n);
    expect(zombie.healthFactorWad).toBe(0n);
    expect(zombie.isLiquidatable).toBe(true);
    expect(zombie.isZombieLiquidation).toBe(true);
    expect(zombie.isFullLiquidation).toBe(true);
    expect(zombie.seizeShares).toBe(0n);
    expect(zombie.seizeAmountColUnits).toBe(0n);
    expect(zombie.repayAmountLoanUnits).toBe(0n);
    expect(zombie.protocolFeeColUnits).toBe(0n);
    expect(zombie.expectedProfitUsdWad).toBe(0n);
    expect(zombie.badDebtShares).toBe(debtShares);

    // Dust shares whose asset value floors to zero still use the zombie branch
    const dustPool = poolBase({ cTotal: 0n, cShares: 1_000_000_000n });
    const dust = scanPosition(
      MARKET_TON_USDT,
      dustPool,
      {
        marketId: 0,
        owner: 'UQDust',
        colShares: 5n,
        supShares: 0n,
        debtShares,
        pendingWdCol: 0n,
        pendingWdSup: 0n,
      },
      colFeed,
      loanFeed,
      nowTs
    );
    expect(dust.effectiveColAmt).toBe(0n);
    expect(dust.isZombieLiquidation).toBe(true);
    expect(dust.seizeShares).toBe(5n);
    expect(dust.seizeAmountColUnits).toBe(0n);
    expect(dust.badDebtShares).toBe(debtShares);

    // With a pending withdrawal the zombie branch must NOT trigger
    const pendingOnly = scanPosition(
      MARKET_TON_USDT,
      poolBase(),
      {
        marketId: 0,
        owner: 'UQPendingOnly',
        colShares: 0n,
        supShares: 0n,
        debtShares,
        pendingWdCol: 10n * 10n ** 9n * S,
        pendingWdSup: 0n,
      },
      colFeed,
      loanFeed,
      nowTs
    );
    expect(pendingOnly.isZombieLiquidation).toBe(false);
  });

  it('matches on-chain directed rounding (toAssetsCeil debt, floor col, toSharesCeil/shares cap)', () => {
    // Explicit ceil-vs-floor debt boundary: toAssetsFloor=250, toAssetsCeil=251
    const bTotal = 1000n;
    const bShares = 3_000_001n;
    const debtShares = 1_000_000n;
    expect(toAssetsFloor(debtShares, bTotal, bShares)).toBe(250n);
    expect(toAssetsCeil(debtShares, bTotal, bShares)).toBe(251n);

    const roundingPool = poolBase({
      cTotal: 0n,
      cShares: 1_000_000_000n,
      bTotal,
      bShares,
    });
    const zombieRounding = scanPosition(
      MARKET_TON_USDT,
      roundingPool,
      {
        marketId: 0,
        owner: 'UQRoundDebt',
        colShares: 0n,
        supShares: 0n,
        debtShares,
        pendingWdCol: 0n,
        pendingWdSup: 0n,
      },
      colFeed,
      loanFeed,
      nowTs
    );
    expect(zombieRounding.debtAmt).toBe(251n);

    // Non-divisible pool parity: compare every derived field with exact on-chain formulas
    const pool = {
      marketId: 0,
      cTotal: 123_456_789n,
      cShares: 987_654_321_000_000n,
      bTotal: 555_555_555n,
      bShares: 777_777_777_000_000n,
      sTotal: 0n,
      sShares: 0n,
      rReserve: 0n,
      badDebtSocialized: 0n,
      haltedInsolvent: false,
      paused: false,
    };
    const colShares = 111_111_111_111n;
    const pendingWdCol = 222_222_222_222n;
    const posDebtShares = 333_333_333_333n;
    const opp = scanPosition(
      MARKET_TON_USDT,
      pool,
      {
        marketId: 0,
        owner: 'UQParity',
        colShares,
        supShares: 0n,
        debtShares: posDebtShares,
        pendingWdCol,
        pendingWdSup: 0n,
      },
      colFeed,
      loanFeed,
      nowTs
    );
    const effectiveColShares = colShares + pendingWdCol;
    const expectedColAmt = toAssetsFloor(effectiveColShares, pool.cTotal, pool.cShares);
    const expectedActualColAmt = toAssetsFloor(colShares, pool.cTotal, pool.cShares);
    const expectedDebtAmt = toAssetsCeil(posDebtShares, pool.bTotal, pool.bShares);
    // Ensure the chosen numbers actually distinguish ceil from floor
    expect(expectedDebtAmt).not.toBe(muldiv(posDebtShares, pool.bTotal + VIRTUAL_ASSETS, pool.bShares + VIRTUAL_SHARES));
    expect(opp.effectiveColAmt).toBe(expectedColAmt);
    expect(opp.colFreeAmt).toBe(expectedActualColAmt);
    expect(opp.debtAmt).toBe(expectedDebtAmt);

    const expectedColValue = valueInWad(expectedColAmt, colFeed.priceWad, 9);
    const expectedDebtValue = valueInWad(expectedDebtAmt, loanFeed.priceWad, 6);
    const expectedHf = muldiv(
      muldiv(expectedColValue, MARKET_TON_USDT.lltvWad, WAD),
      WAD,
      expectedDebtValue
    );
    expect(opp.colValueUsdWad).toBe(expectedColValue);
    expect(opp.debtValueUsdWad).toBe(expectedDebtValue);
    expect(opp.healthFactorWad).toBe(expectedHf);
    expect(opp.isLiquidatable).toBe(true); // tiny 0.0001 TON collateral vs debt
    // E2-D15: capped repayment does not clear total debt, so it is not a full close.
    expect(opp.isFullLiquidation).toBe(false);

    // On-chain cap triggers (dust collateral): seize exactly all actual colShares/assets
    expect(opp.seizeShares).toBe(colShares);
    expect(opp.seizeAmountColUnits).toBe(expectedActualColAmt);
    const lifWad = computeDynamicLif(MARKET_TON_USDT, expectedHf).lifWad;
    const actualColValue = valueInWad(expectedActualColAmt, colFeed.priceWad, 9);
    const maxDebtByActual = muldivC(
      muldiv(actualColValue, WAD, lifWad),
      10n ** 6n,
      loanFeed.priceWad
    );
    expect(opp.repayAmountLoanUnits).toBeLessThanOrEqual(maxDebtByActual);
    // Shares helpers parity
    expect(toSharesFloor(opp.repayAmountLoanUnits, pool.bTotal, pool.bShares)).toBeGreaterThanOrEqual(0n);
    expect(
      toSharesCeil(opp.seizeAmountColUnits, pool.cTotal, pool.cShares)
    ).toBeGreaterThanOrEqual(0n);
  });
});

describe('H-8 PolicyEngine Bounded State', () => {
  const nowTs = 1_766_260_000;
  const baseCandidate = (owner: string, now = nowTs): LiquidationCandidate => ({
    marketId: 0,
    owner,
    healthFactorWad: wad(0.95),
    oracleAgeSec: 5,
    maxOracleAgeSec: 120,
    relativeSpreadWad: wad(0.005),
    maxRelativeSpreadWad: wad(0.02),
    debtAmt: 500_000_000n,
    seizeAmt: 110_000_000_000n,
    expectedProfitUsdWad: wad(12.0),
    gasCostUsdWad: wad(0.5),
    marketHaltedInsolvent: false,
    nowTs: now,
  });
  const rawOwner = (i: number): string => `0:${i.toString(16).padStart(64, '0')}`;

  it('expires lastAttemptByKey by TTL in addition to in-flight TTL', () => {
    const engine = new PolicyEngine({
      minMarginUsdWad: wad(1.0),
      cooldownSec: 10,
      maxGlobalTxPerMinute: 100,
      inFlightTtlSec: 50,
      lastAttemptTtlSec: 60,
      maxTrackedKeys: 100,
    });
    const owner = rawOwner(1);
    expect(engine.evaluate(baseCandidate(owner), true).allow).toBe(true);
    let snap = engine.exportState();
    expect(Object.keys(snap.inFlightKeys)).toHaveLength(1);
    expect(Object.keys(snap.lastAttemptByKey)).toHaveLength(1);

    // At +55s in-flight TTL expired; lastAttempt still tracked (55 < 60)
    const at55 = engine.evaluate(baseCandidate(owner, nowTs + 55), false);
    expect(at55.reasons).not.toContain('ERR_DUPLICATE_IN_FLIGHT');
    expect(at55.reasons).not.toContain('ERR_COOLDOWN_ACTIVE');
    expect(at55.allow).toBe(true);
    snap = engine.exportState();
    expect(Object.keys(snap.inFlightKeys)).toHaveLength(0);
    expect(Object.keys(snap.lastAttemptByKey)).toHaveLength(1);

    // At +60s lastAttempt TTL expires and the entry is pruned
    engine.evaluate(baseCandidate(owner, nowTs + 60), false);
    snap = engine.exportState();
    expect(Object.keys(snap.lastAttemptByKey)).toHaveLength(0);
  });

  it('caps inFlightKeys and lastAttemptByKey with oldest-entry eviction and on restore', () => {
    const engine = new PolicyEngine({
      minMarginUsdWad: wad(1.0),
      cooldownSec: 0,
      maxGlobalTxPerMinute: 100,
      inFlightTtlSec: 180,
      lastAttemptTtlSec: 3600,
      maxTrackedKeys: 3,
    });
    for (let i = 0; i < 6; i++) {
      engine.recordBroadcast(0, rawOwner(i), nowTs + i);
    }
    let snap = engine.exportState();
    expect(Object.keys(snap.inFlightKeys)).toHaveLength(3);
    expect(Object.keys(snap.lastAttemptByKey)).toHaveLength(3);
    const keys = Object.keys(snap.lastAttemptByKey);
    // Newest three timestamps retained; oldest three evicted
    for (const kept of [rawOwner(3), rawOwner(4), rawOwner(5)]) {
      expect(keys).toContain(`0:${kept}`);
      expect(Object.keys(snap.inFlightKeys)).toContain(`0:${kept}`);
    }
    for (const evicted of [rawOwner(0), rawOwner(1), rawOwner(2)]) {
      expect(keys).not.toContain(`0:${evicted}`);
    }

    // Evicted oldest key can be evaluated; newest still in-flight
    const evictedEval = engine.evaluate(baseCandidate(rawOwner(0), nowTs + 6), false);
    expect(evictedEval.allow).toBe(true);
    const newestEval = engine.evaluate(baseCandidate(rawOwner(5), nowTs + 6), false);
    expect(newestEval.reasons).toContain('ERR_DUPLICATE_IN_FLIGHT');

    // Restoring an oversized snapshot trims deterministically to the newest keys
    const restored = new PolicyEngine({
      minMarginUsdWad: wad(1.0),
      cooldownSec: 0,
      maxGlobalTxPerMinute: 100,
      inFlightTtlSec: 180,
      lastAttemptTtlSec: 3600,
      maxTrackedKeys: 3,
    });
    const bigLast: Record<string, number> = {};
    const bigInFlight: Record<string, number> = {};
    for (let i = 0; i < 10; i++) {
      const key = `0:${rawOwner(i)}`;
      bigLast[key] = nowTs + i;
      bigInFlight[key] = nowTs + 180 + i;
    }
    restored.restoreState({
      lastAttemptByKey: bigLast,
      inFlightKeys: bigInFlight,
      recentTxTimestamps: [nowTs],
    });
    snap = restored.exportState();
    expect(Object.keys(snap.lastAttemptByKey)).toHaveLength(3);
    expect(Object.keys(snap.inFlightKeys)).toHaveLength(3);
    expect(snap.lastAttemptByKey[`0:${rawOwner(9)}`]).toBe(nowTs + 9);
    expect(snap.lastAttemptByKey[`0:${rawOwner(0)}`]).toBeUndefined();
    expect(snap.inFlightKeys[`0:${rawOwner(9)}`]).toBe(nowTs + 189);

    expect(
      () =>
        new PolicyEngine({
          minMarginUsdWad: wad(1.0),
          cooldownSec: 10,
          maxGlobalTxPerMinute: 10,
          maxTrackedKeys: 0,
        })
    ).toThrow(/maxTrackedKeys/);
    expect(
      () =>
        new PolicyEngine({
          minMarginUsdWad: wad(1.0),
          cooldownSec: 10,
          maxGlobalTxPerMinute: 10,
          lastAttemptTtlSec: 0,
        })
    ).toThrow(/lastAttemptTtlSec/);
  });
});

describe('WASM MIME/CSP Hardening (AEGIS-H6 / M10 preserved)', () => {
  it('serves application/wasm and only adds wasm-unsafe-eval to script-src', () => {
    const caddy = fs.readFileSync(
      path.resolve(__dirname, '../deploy/caddy-pq-tls.Caddyfile'),
      'utf8'
    );
    const nginx = fs.readFileSync(
      path.resolve(__dirname, '../deploy/nginx-pq-tls.conf'),
      'utf8'
    );
    const html = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/index.html'),
      'utf8'
    );
    for (const cfg of [caddy, nginx]) {
      expect(cfg).toContain('application/wasm');
      expect(cfg).toContain("script-src 'self' 'wasm-unsafe-eval'");
      expect(cfg).toContain("default-src 'self'");
      expect(cfg).toContain("style-src 'self';");
      expect(cfg).not.toContain("'unsafe-eval'");
      expect(cfg).not.toContain("'unsafe-inline'");
    }
    expect(caddy).toContain('curves x25519mlkem768 x25519');
    expect(caddy).not.toMatch(/^\s*ciphers\s+/m);
    expect(nginx).toContain('ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519;');

    expect(html).toContain('http-equiv="Content-Security-Policy"');
    expect(html).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(html).toContain("default-src 'self'");
    expect(html).not.toContain("'unsafe-eval'");
    expect(html).not.toContain("'unsafe-inline'");

    // Synced wasm artifact exists and has the WebAssembly magic bytes
    const wasmBytes = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/public/aegis_pq_wasm.wasm')
    );
    expect(wasmBytes.length).toBeGreaterThan(10_000);
    expect(wasmBytes.subarray(0, 4).equals(Buffer.from([0x00, 0x61, 0x73, 0x6d]))).toBe(true);
  });
});

// ============================================================
// TMA Test Web App — Indexer API client + Demo Mode
// ============================================================

describe('TMA Test Web App Indexer API Client', () => {
  function jsonResponse(
    body: unknown,
    opts: { status?: number; rawText?: string } = {}
  ): { ok: boolean; status: number; text: () => Promise<string> } {
    const status = opts.status ?? 200;
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => (opts.rawText !== undefined ? opts.rawText : JSON.stringify(body)),
    };
  }

  it('API-H-01/M-02/M-04 parses 503 degraded health, cold epoch roots and KYT health fields', async () => {
    const zeroRoot = '0'.repeat(64);
    const degradedHealth = {
      status: 'degraded',
      ready: false,
      ticksCompleted: 0,
      uptimeSec: 4,
      pqTlsRecommended: 'X25519MLKEM768',
      marketsCount: 3,
      epochId: '0',
      epochTs: 0,
      epochRootHex: zeroRoot,
      kytEnabled: true,
      kytProvider: 'local_denylist',
      kytDenylistEntries: 0,
    };
    const client = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async (url) => {
        if (url.endsWith('/health')) return jsonResponse(degradedHealth, { status: 503 });
        return jsonResponse({ error: 'not_found' }, { status: 404 });
      },
    });
    const health = await client.getHealth();
    expect(health.status).toBe('degraded');
    expect(health.ready).toBe(false);
    expect(health.ticksCompleted).toBe(0);
    expect(health.epochId).toBe('0');
    expect(health.epochRootHex).toBe(zeroRoot);
    expect(health.kytEnabled).toBe(true);
    expect(health.kytProvider).toBe('local_denylist');
    expect(health.kytDenylistEntries).toBe(0);

    // Empty epochRootHex tolerated only for degraded/cold responses (API-M-02).
    const coldEmptyHealth = {
      ...degradedHealth,
      epochRootHex: '',
    };
    expect(parseHealthResponse(coldEmptyHealth).epochRootHex).toBe('');
    expect(() => parseHealthResponse(coldEmptyHealth).status).not.toThrow();
    expect(() =>
      parseHealthResponse({
        ...DEMO_HEALTH,
        epochId: '1042',
        epochRootHex: '',
      })
    ).toThrow(/epochRootHex must be 32-byte hex/);
    const coldMarkets = {
      epochId: '0',
      epochTs: 0,
      epochRootHex: '',
      markets: DEMO_MARKETS_RESPONSE.markets,
    };
    expect(parseMarketsResponse(coldMarkets).epochRootHex).toBe('');
    expect(
      parseMarketsResponse({ ...coldMarkets, epochRootHex: '0'.repeat(64) }).epochRootHex
    ).toBe('0'.repeat(64));
    expect(() =>
      parseMarketsResponse({
        ...DEMO_MARKETS_RESPONSE,
        epochRootHex: '',
      })
    ).toThrow(/epochRootHex must be 32-byte hex/);

    // Other non-503 HTTP errors still surface as http_error.
    const serverError = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () => jsonResponse({ error: 'boom' }, { status: 502 }),
    });
    await expect(serverError.getHealth()).rejects.toMatchObject({
      code: 'http_error',
      status: 502,
    });
  });

  it('API-L-03 accepts optional hasMore/nextOffset pagination envelope fields', async () => {
    const client = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () =>
        jsonResponse({
          marketId: 0,
          total: 3,
          limit: 2,
          offset: 0,
          hasMore: true,
          nextOffset: 2,
          positions: [DEMO_ACCOUNT.positions[0]],
        }),
    });
    const page = await client.getMarketPositions(0);
    expect(page.supported).toBe(true);
    expect(page.positions).toHaveLength(1);
    expect(page.total).toBe(3);
    expect(page.limit).toBe(2);
    expect(page.offset).toBe(0);
    expect(page.hasMore).toBe(true);
    expect(page.nextOffset).toBe(2);

    const lastPage = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () =>
        jsonResponse({
          marketId: 0,
          total: 1,
          limit: 50,
          offset: 0,
          hasMore: false,
          nextOffset: null,
          positions: [DEMO_ACCOUNT.positions[0]],
        }),
    });
    const last = await lastPage.getMarketPositions(0);
    expect(last.hasMore).toBe(false);
    expect(last.nextOffset).toBeNull();

    // Invalid optional pagination fields rejected by strict schema.
    const badPagination = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () =>
        jsonResponse({
          marketId: 0,
          positions: [DEMO_ACCOUNT.positions[0]],
          hasMore: 'yes',
        }),
    });
    await expect(badPagination.getMarketPositions(0)).rejects.toMatchObject({
      code: 'invalid_schema',
    });
  });

  it('parses health, markets, market by id, positions, and optional market positions', async () => {
    const calls: Array<{ url: string; init?: any }> = [];
    const fetchFn = async (url: string, init?: any) => {
      calls.push({ url, init });
      if (url.endsWith('/health')) return jsonResponse(DEMO_HEALTH);
      if (url.endsWith('/api/v1/markets')) return jsonResponse(DEMO_MARKETS_RESPONSE);
      if (url.endsWith('/api/v1/markets/0/positions')) {
        return jsonResponse({ marketId: 0, positions: [DEMO_ACCOUNT.positions[0]] });
      }
      if (url.endsWith('/api/v1/markets/1')) return jsonResponse(DEMO_MARKETS_RESPONSE.markets[1]);
      if (url.includes('/api/v1/positions/')) return jsonResponse(DEMO_ACCOUNT);
      return jsonResponse({ error: 'not_found' }, { status: 404 });
    };
    const client = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com/',
      fetchFn,
      timeoutMs: 500,
    });
    expect(client.baseUrl).toBe('https://indexer.example.com');
    expect(await client.getHealth()).toEqual(DEMO_HEALTH);
    expect(await client.getMarkets()).toEqual(DEMO_MARKETS_RESPONSE);
    expect(await client.getMarket(1)).toEqual(DEMO_MARKETS_RESPONSE.markets[1]);
    expect(await client.getPositions(DEMO_ADDRESS.raw)).toEqual(DEMO_ACCOUNT);
    const byMarket = await client.getMarketPositions(0, DEMO_ADDRESS.raw);
    expect(byMarket.supported).toBe(true);
    expect(byMarket.marketId).toBe(0);
    expect(byMarket.positions).toHaveLength(1);
    expect(byMarket.positions[0].marketId).toBe(0);

    expect(calls.map((c) => c.url)).toEqual([
      'https://indexer.example.com/health',
      'https://indexer.example.com/api/v1/markets',
      'https://indexer.example.com/api/v1/markets/1',
      `https://indexer.example.com/api/v1/positions/${DEMO_ADDRESS.raw}`,
      'https://indexer.example.com/api/v1/markets/0/positions',
    ]);
    expect(calls[0].init.method).toBe('GET');
    expect(calls[0].init.headers.Accept).toBe('application/json');
    expect(calls[0].init.signal).toBeDefined();

    // Graceful fallback when an older indexer lacks /markets/:id/positions
    let fallbackCalls = 0;
    const older = new AegisIndexerClient({
      baseUrl: DEFAULT_LOCAL_API_BASE_URL,
      fetchFn: async () => {
        fallbackCalls++;
        return jsonResponse({ error: 'not_found' }, { status: 404 });
      },
    });
    expect(await older.getMarketPositions(2)).toEqual({
      marketId: 2,
      positions: [],
      supported: false,
    });
    expect(fallbackCalls).toBe(1);
  });

  it('AUD2-H3/L5 parses exact Rust aegis-indexer JSON contract shapes (PQ + telemetry-only + real share fields)', async () => {
    const friendlyZero = new Address(0, Buffer.from('00'.repeat(32), 'hex')).toString({
      bounceable: false,
      urlSafe: true,
    });
    const posAddr = `0:${'21'.repeat(32)}`;
    // Exact serde(rename_all="camelCase") MarketTelemetry shape emitted by
    // services-rs/crates/aegis-indexer/src/state.rs (optional fields omitted).
    const rustMarket = (marketId: number, name: string, colSymbol: string, loanSymbol: string) => ({
      marketId,
      name,
      colSymbol,
      loanSymbol,
      lltvPct: marketId === 2 ? 94 : marketId === 1 ? 75 : 77,
      sTotal: '1000000000000000000',
      bTotal: '500000000000000000',
      rReserve: '1000',
      badDebtSocialized: '0',
      utilizationPct: 50,
      ewmaOutflowWad: '0',
      tvlRefEmaWad: '1000000000000000000',
      cbGammaPct: 15,
      cbUtilizationPct: 20,
      quarantinedCount: 0,
      quarantineAmountLoan: '0',
      oracleAgeSec: 12,
      haltedInsolvent: false,
      paused: false,
      maxSupplyCap: '0',
      maxColCap: '0',
      sunsetMode: false,
    });
    const rustMarkets = {
      epochId: '1042',
      epochTs: 1_766_259_988,
      epochRootHex: 'cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51',
      markets: [
        rustMarket(0, 'TON / USDT', 'TON', 'USDT'),
        rustMarket(1, 'tsTON / USDT', 'tsTON', 'USDT'),
        rustMarket(2, 'tsTON / TON', 'tsTON', 'TON'),
      ],
    };
    const markets = parseMarketsResponse(rustMarkets);
    expect(markets.epochId).toBe('1042');
    expect(markets.markets[0].oraclePriceUsd).toBeUndefined();
    expect(computeMarketMetrics(markets.markets[0]).oracleColPriceUsd).toBe(5.0);

    // Exact UserPositionRecord including Rust's real share + authoritative HF fields.
    const rustPosition = {
      marketId: 0,
      marketName: 'TON / USDT',
      colAmount: '500000',
      supAmount: '0',
      debtAmount: '200',
      healthFactor: 0.5,
      pendingWdCol: '0',
      pendingWdSup: '0',
      healthFactorWad: '550000000000000000',
      effectiveColShares: '1000000',
      colShares: '1000000',
      supplyShares: '0',
      debtShares: '100',
      isLiquidatable: true,
      positionAddress: posAddr,
    };
    const parsedPosition = parseUserPositionRecord(rustPosition);
    expect(parsedPosition.colShares).toBe('1000000');
    expect(parsedPosition.supplyShares).toBe('0');
    expect(parsedPosition.debtShares).toBe('100');
    expect(parsedPosition.effectiveColShares).toBe('1000000');
    expect(parsedPosition.healthFactorWad).toBe('550000000000000000');
    expect(parsedPosition.positionAddress).toBe(posAddr);
    expect(parsedPosition.isLiquidatable).toBe(true);

    const rustAccountWithPq = {
      address: friendlyZero,
      xmssHeight: 12,
      xmssRootHex: 'aa'.repeat(32),
      tep911BackupHash: 'bb'.repeat(32),
      slots: [
        { slot: 0, nextLeaf: 7, capacity: 1024, remaining: 1017 },
        { slot: 1, nextLeaf: 0, capacity: 1024, remaining: 1024 },
        { slot: 2, nextLeaf: 0, capacity: 1024, remaining: 1024 },
        { slot: 3, nextLeaf: 0, capacity: 1024, remaining: 1024 },
      ],
      positions: [rustPosition],
    };
    const parsedAccount = parseUserAccountResponse(rustAccountWithPq);
    expect(parsedAccount.xmssHeight).toBe(12);
    expect(parsedAccount.xmssRootHex).toBe('aa'.repeat(32));
    expect(parsedAccount.tep911BackupHash).toBe('bb'.repeat(32));
    expect(parsedAccount.slots).toHaveLength(4);
    expect(parsedAccount.slots[0]).toEqual({ slot: 0, nextLeaf: 7, capacity: 1024, remaining: 1017 });
    expect(parsedAccount.positions[0]).toEqual(parsedPosition);

    // Telemetry-only discovered-owner record emitted when getPqState is absent.
    const rustTelemetryOnly = {
      address: friendlyZero,
      xmssHeight: 0,
      xmssRootHex: '',
      tep911BackupHash: null,
      slots: [],
      positions: [
        {
          marketId: 0,
          marketName: 'TON / USDT',
          colAmount: '0',
          supAmount: '0',
          debtAmount: '0',
          healthFactor: 0,
          pendingWdCol: '0',
          pendingWdSup: '0',
          healthFactorWad: '0',
          effectiveColShares: '0',
          colShares: '0',
          supplyShares: '0',
          debtShares: '0',
          isLiquidatable: false,
          positionAddress: posAddr,
        },
      ],
    };
    const parsedTelemetry = parseUserAccountResponse(rustTelemetryOnly);
    expect(parsedTelemetry.xmssHeight).toBe(0);
    expect(parsedTelemetry.xmssRootHex).toBe('');
    expect(parsedTelemetry.tep911BackupHash).toBeNull();
    expect(parsedTelemetry.slots).toEqual([]);
    expect(parsedTelemetry.positions[0].marketId).toBe(0);
    expect(parsedTelemetry.positions[0].positionAddress).toBe(posAddr);

    // Partially populated PQ metadata still follows the strict path and fails.
    expect(() =>
      parseUserAccountResponse({ ...rustTelemetryOnly, xmssHeight: 12 })
    ).toThrow(/xmssRootHex|64 hex/);
    expect(() =>
      parseUserAccountResponse({
        ...rustTelemetryOnly,
        tep911BackupHash: 'cc'.repeat(32),
      })
    ).toThrow(/telemetry-only/);
    expect(() =>
      parseUserAccountResponse({
        ...rustAccountWithPq,
        slots: rustAccountWithPq.slots.slice(0, 3),
      })
    ).toThrow(/4 device slots/);

    // End-to-end client parse of raw serialized Rust responses.
    const client = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async (url) => {
        if (url.endsWith('/api/v1/markets')) return jsonResponse(rustMarkets);
        if (url.includes('/api/v1/positions/')) return jsonResponse(rustAccountWithPq);
        return jsonResponse({ error: 'not_found' }, { status: 404 });
      },
    });
    expect((await client.getMarkets()).markets).toHaveLength(3);
    const fetched = await client.getPositions(friendlyZero);
    expect(fetched.positions[0].colShares).toBe('1000000');
    expect(fetched.positions[0].healthFactorWad).toBe('550000000000000000');
  });

  it('rejects malformed JSON, non-finite / invalid schema, HTTP errors, and timeouts', async () => {
    const badJson = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse(null, { rawText: '{bad json' }),
    });
    await expect(badJson.getHealth()).rejects.toThrow(/Malformed JSON/);
    await expect(badJson.getHealth()).rejects.toMatchObject({ code: 'malformed_json' });

    const http500 = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse({ error: 'boom' }, { status: 500 }),
    });
    await expect(http500.getMarkets()).rejects.toThrow(/HTTP 500/);
    await expect(http500.getMarkets()).rejects.toMatchObject({ code: 'http_error', status: 500 });

    const notFound = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse({ error: 'position_not_found' }, { status: 404 }),
    });
    await expect(notFound.getPositions(DEMO_ADDRESS.raw)).rejects.toMatchObject({
      code: 'not_found',
      status: 404,
    });

    // Schema validation: 2 markets, Infinity from 1e999, negative / non-string fields
    const wrongCount = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () =>
        jsonResponse({
          ...DEMO_MARKETS_RESPONSE,
          markets: DEMO_MARKETS_RESPONSE.markets.slice(0, 2),
        }),
    });
    await expect(wrongCount.getMarkets()).rejects.toThrow(/exactly 3 markets/);

    const infiniteUtil = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => {
        const raw = JSON.stringify(DEMO_MARKETS_RESPONSE).replace(
          '"utilizationPct":74.29',
          '"utilizationPct":1e999'
        );
        return jsonResponse(null, { rawText: raw });
      },
    });
    await expect(infiniteUtil.getMarkets()).rejects.toThrow(/finite number/);

    const negativeSupply = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => {
        const raw = JSON.stringify(DEMO_MARKETS_RESPONSE).replace(
          '"sTotal":"2450000000000"',
          '"sTotal":"-2450000000000"'
        );
        return jsonResponse(null, { rawText: raw });
      },
    });
    await expect(negativeSupply.getMarkets()).rejects.toThrow(/decimal integer string/);

    const badHealth = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse({ ...DEMO_HEALTH, marketsCount: 0 }),
    });
    await expect(badHealth.getHealth()).rejects.toThrow(/marketsCount/);
    expect(() => parseHealthResponse(null)).toThrow(/expected an object/);

    // Non-finite / invalid API responses never throw raw TypeErrors
    const nullBody = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse(null, { rawText: 'null' }),
    });
    await expect(nullBody.getMarkets()).rejects.toMatchObject({ code: 'invalid_schema' });

    // Timeout via AbortController
    const abortFetch = (_url: string, init?: any) =>
      new Promise<never>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      });
    const timed = new AegisIndexerClient({
      baseUrl: 'http://127.0.0.1:8080',
      fetchFn: abortFetch,
      timeoutMs: 15,
    });
    await expect(timed.getHealth()).rejects.toThrow(/timed out/);
    await expect(timed.getHealth()).rejects.toMatchObject({ code: 'timeout' });

    const networkDown = new AegisIndexerClient({
      baseUrl: 'http://127.0.0.1:8080',
      fetchFn: async () => {
        throw new Error('network down');
      },
    });
    await expect(networkDown.getHealth()).rejects.toThrow(/Network request failed/);
  });

  it('strictly validates API base URLs (http/https only; rejects javascript:, data:, credentials)', () => {
    expect(validateApiBaseUrl('http://localhost:8080/')).toBe('http://localhost:8080');
    expect(validateApiBaseUrl('https://indexer.example.com/prefix/')).toBe(
      'https://indexer.example.com/prefix'
    );
    expect(validateApiBaseUrl('  HTTP://127.0.0.1:9000  ')).toBe('http://127.0.0.1:9000');
    expect(validateApiBaseUrl('http://[::1]:8080')).toBe('http://[::1]:8080');
    // AUD2-I2: plaintext http:// is restricted to loopback; https:// is allowed remotely.
    for (const remoteHttp of [
      'http://example.com',
      'http://192.168.1.20:8080',
      'http://10.0.0.5',
      'http://127.0.0.1.evil.example',
      'http://localhost.evil.example:8080',
    ]) {
      expect(() => validateApiBaseUrl(remoteHttp)).toThrow(/loopback|https:\/\//);
      expect(() => new AegisIndexerClient({ baseUrl: remoteHttp })).toThrow(/loopback|https:\/\//);
    }
    for (const bad of [
      'javascript:alert(1)',
      'data:text/html,<h1>x</h1>',
      'ftp://example.com',
      'file:///etc/passwd',
      'not a url',
      'http://user:pass@localhost:8080',
      'https://example.com?x=1',
      'https://example.com/#frag',
      '',
    ]) {
      expect(() => validateApiBaseUrl(bad)).toThrow();
    }
    expect(() => validateApiBaseUrl('javascript:alert(1)')).toThrow(/only http:\/\/ and https:\/\//);
    expect(() => new AegisIndexerClient({ baseUrl: 'data:text/html,x' })).toThrow(/only http/);
  });

  it('ships a complete deterministic Demo Mode dataset for all 3 markets + sample position', async () => {
    const demo = createIndexerClient({ mode: 'demo' });
    expect(demo.mode).toBe('demo');
    expect(demo.baseUrl).toBeNull();

    const health = await demo.getHealth();
    expect(health.status).toBe('ok');
    expect(health.marketsCount).toBe(3);
    expect(health.pqTlsRecommended).toBe('X25519MLKEM768');

    const resp = await demo.getMarkets();
    expect(resp.markets).toHaveLength(3);
    expect(resp.markets.map((m) => m.name)).toEqual(['GRAM / USDT', 'tsTON / USDT', 'tsTON / GRAM']);
    expect(resp.markets.map((m) => m.lltvPct)).toEqual([77, 75, 94]);
    expect(resp.markets.map((m) => m.marketId)).toEqual([0, 1, 2]);
    for (const market of resp.markets) {
      expect(BigInt(market.sTotal) > 0n).toBe(true);
      expect(BigInt(market.bTotal) > 0n).toBe(true);
      expect(Number.isFinite(market.utilizationPct)).toBe(true);
      expect(Number.isFinite(market.oraclePriceUsd)).toBe(true);
      expect(Number.isFinite(market.guardedTvlCapUsd)).toBe(true);
      const metrics = computeMarketMetrics(market);
      expect(Number.isFinite(metrics.tvlUsd)).toBe(true);
      expect(metrics.tvlUsd).toBeGreaterThan(0);
      expect(metrics.freshness).toBe('fresh');
      expect(metrics.guardedTvlCapProgressPct).not.toBeNull();
    }
    expect(await demo.getMarket(2)).toEqual(DEMO_MARKETS_RESPONSE.markets[2]);

    const account = await demo.getPositions(DEMO_ADDRESS.raw);
    expect(account.slots).toHaveLength(4);
    expect(account.slots.map((s) => s.slot)).toEqual([0, 1, 2, 3]);
    expect(account.positions.map((p) => p.marketId)).toEqual([0, 1, 2]);
    expect(account.positions[0].pendingWdCol).toBe('150.0');
    expect(account.xmssHeight).toBe(12);
    expect(account.xmssRootHex).toMatch(/^[0-9a-f]{64}$/);
    expect(await demo.getPositions(DEMO_ADDRESS.friendly)).toEqual(DEMO_ACCOUNT);

    const friendlier = await demo.getMarketPositions(1, DEMO_ADDRESS.friendly);
    expect(friendlier.supported).toBe(true);
    expect(friendlier.positions).toHaveLength(1);
    expect(friendlier.positions[0].marketId).toBe(1);

    await expect(demo.getPositions(`0:${'11'.repeat(32)}`)).rejects.toMatchObject({
      status: 404,
    });
    await expect(demo.getMarket(3)).rejects.toThrow();

    // Returned fixtures are defensive copies: mutating them never corrupts Demo Mode.
    const copy = await demo.getMarkets();
    copy.markets[0].name = 'MUTATED';
    expect((await demo.getMarkets()).markets[0].name).toBe('GRAM / USDT');
    const accountCopy = await demo.getPositions(DEMO_ADDRESS.raw);
    accountCopy.positions[0].colAmount = '999999';
    expect((await demo.getPositions(DEMO_ADDRESS.raw)).positions[0].colAmount).toBe('1500.0');
  });
});

// ============================================================
// TMA Test Web App — exact BOC builder, wallet adapter, C1 HF simulator
// ============================================================

describe('TMA Test Web App Transaction Builder & C1 HF Simulator', () => {
  const addrOwner = new Address(0, Buffer.from('11'.repeat(32), 'hex'));
  const addrRecipient = new Address(0, Buffer.from('22'.repeat(32), 'hex'));
  const addrPool = new Address(0, Buffer.from('33'.repeat(32), 'hex'));
  const addrUserPos = new Address(0, Buffer.from('44'.repeat(32), 'hex'));
  const addrMaster = new Address(-1, Buffer.from('55'.repeat(32), 'hex'));

  function makeSig(counter = 7, height = 12, seed = 0xab): WotsSignatureInput {
    return {
      counter,
      leafIdx: 5,
      validUntil: 2_000_000_000,
      chains: Array.from({ length: 136 }, (_, i) => new Uint8Array(32).fill((i + seed) & 0xff)),
      authPath: Array.from({ length: height }, (_, i) => new Uint8Array(32).fill((i + 1) & 0xff)),
    };
  }

  function parseBoc(hex: string): Cell {
    const cells = Cell.fromBoc(Buffer.from(hex, 'hex'));
    expect(cells).toHaveLength(1);
    return cells[0];
  }

  function u32Buf(n: number): Buffer {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n >>> 0, 0);
    return b;
  }
  function u64Buf(n: bigint): Buffer {
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(n, 0);
    return b;
  }
  function u128Buf(n: bigint): Buffer {
    return Buffer.from(n.toString(16).padStart(32, '0'), 'hex');
  }
  function i8Buf(n: number): Buffer {
    const b = Buffer.alloc(1);
    b.writeInt8(n, 0);
    return b;
  }
  function sha256Parts(...parts: Buffer[]): Buffer {
    const h = createHash('sha256');
    for (const p of parts) h.update(p);
    return h.digest();
  }
  function bytesHex(value: Uint8Array | Buffer): string {
    return Buffer.from(value).toString('hex');
  }

  it('builds exact TEP-74 jetton transfer bodies for Supply, Deposit Collateral, and Repay', () => {
    const amount = 1_500_000n;
    const opId = 42n;

    // Supply (SUBOP_SUPPLY = 0x01)
    const supply = buildSupplyTx({
      marketId: 0,
      opId,
      amount,
      owner: addrOwner,
      recipient: addrRecipient,
      poolAddress: addrPool,
    });
    expect(supply.action).toBe('supply');
    expect(supply.opcode).toBe(TX_OPCODES.JETTON_TRANSFER);
    expect(supply.opcodeHex).toBe('0x0f8a7ea5');
    expect(supply.subOp).toBe(0x01);
    expect(supply.requiresPqSignature).toBe(false);
    expect(supply.signed).toBe(false);
    expect(supply.attachedTonNano).toBe(TX_GAS.JETTON_TOTAL_ATTACHED_TON);
    expect(supply.gasFloorNano).toBe(230_000_000n);
    expect(supply.attachedTonNano).toBeGreaterThanOrEqual(supply.gasFloorNano);
    expect(Buffer.from(supply.bocBase64, 'base64').toString('hex')).toBe(supply.bocHex);
    expect(supply.payloadHashHex).toMatch(/^[0-9a-f]{64}$/);
    expect(supply.breakdown.length).toBeGreaterThan(4);

    const parseTransfer = (built: ReturnType<typeof buildSupplyTx>) => {
      const s = parseBoc(built.bocHex).beginParse();
      expect(s.loadUint(32)).toBe(0x0f8a7ea5);
      expect(s.loadUintBig(64)).toBe(opId);
      expect(s.loadCoins()).toBe(amount);
      expect(s.loadAddress().equals(addrPool)).toBe(true);
      expect(s.loadAddress().equals(addrOwner)).toBe(true);
      expect(s.loadBit()).toBe(false); // custom_payload = null
      expect(s.loadCoins()).toBe(TX_GAS.JETTON_FORWARD_TON);
      expect(s.loadBit()).toBe(true); // forward_payload stored as ref
      const fwd = s.loadRef().beginParse();
      expect(s.remainingBits).toBe(0);
      expect(s.remainingRefs).toBe(0);
      return fwd;
    };
    const supplyFwd = parseTransfer(supply);
    expect(supplyFwd.loadUint(8)).toBe(0x01);
    expect(supplyFwd.loadUintBig(64)).toBe(opId);
    expect(supplyFwd.loadAddress().equals(addrRecipient)).toBe(true);
    expect(supplyFwd.remainingBits).toBe(0);

    // Deposit Collateral (SUBOP_DEPOSIT_COL = 0x02)
    const deposit = buildDepositColTx({
      marketId: 1,
      opId,
      amount,
      owner: addrOwner,
      recipient: addrRecipient,
      poolAddress: addrPool,
    });
    expect(deposit.subOp).toBe(0x02);
    const depositFwd = parseTransfer(deposit);
    expect(depositFwd.loadUint(8)).toBe(0x02);
    expect(depositFwd.loadUintBig(64)).toBe(opId);
    expect(depositFwd.loadAddress().equals(addrRecipient)).toBe(true);
    expect(depositFwd.remainingBits).toBe(0);

    // Repay (SUBOP_REPAY = 0x03)
    const repay = buildRepayTx({
      marketId: 2,
      opId,
      amount,
      owner: addrOwner,
      recipient: addrRecipient,
      poolAddress: addrPool,
    });
    expect(repay.subOp).toBe(0x03);
    const repayFwd = parseTransfer(repay);
    expect(repayFwd.loadUint(8)).toBe(0x03);
    expect(repayFwd.loadUintBig(64)).toBe(opId);
    expect(repayFwd.loadAddress().equals(addrRecipient)).toBe(true);
    expect(repayFwd.remainingBits).toBe(0);

    // No-provided pool address falls back to deterministic Basechain placeholder.
    const defaulted = buildSupplyTx({ marketId: 0, opId, amount, owner: addrOwner });
    const defaultPool = getDefaultPoolAddress(0);
    expect(defaultPool.workChain).toBe(0);
    const ds = parseBoc(defaulted.bocHex).beginParse();
    ds.skip(32 + 64);
    expect(ds.loadCoins()).toBe(amount);
    expect(ds.loadAddress().equals(defaultPool)).toBe(true);
  });

  it('builds exact PQ action bodies + WOTS signature cells + payload hashes for Borrow, Withdraws, Emergency Exit', () => {
    const sig = makeSig(99, 12);
    const proof = beginCell().storeUint(0xdeadbeef, 32).endCell();
    const opId = 77n;
    const leafIdx = 5;
    const validUntil = 2_000_000_000;
    const recipientHash = Buffer.from(addrRecipient.hash);

    // ---- Borrow (OP_POS_BORROW = 0xae100012) ----
    const borrowAmount = 500_000_000n;
    const maxDebtShares = 123n;
    const borrow = buildBorrowTx({
      marketId: 0,
      opId,
      amount: borrowAmount,
      owner: addrOwner,
      recipient: addrRecipient,
      userPositionAddress: addrUserPos,
      maxDebtShares,
      leafIdx,
      validUntil,
      signature: sig,
      oracleDualProof: proof,
    });
    expect(borrow.opcode).toBe(0xae100012);
    expect(borrow.requiresPqSignature).toBe(true);
    expect(borrow.signed).toBe(true);
    expect(borrow.attachedTonNano).toBe(400_000_000n);
    expect(borrow.gasFloorNano).toBe(220_000_000n);
    const expectedBorrowHash = sha256Parts(
      u32Buf(0xae100012),
      u64Buf(opId),
      u128Buf(borrowAmount),
      i8Buf(0),
      recipientHash,
      u128Buf(maxDebtShares)
    );
    expect(borrow.payloadHashHex).toBe(expectedBorrowHash.toString('hex'));
    expect(Buffer.from(borrow.payloadHash).toString('hex')).toBe(expectedBorrowHash.toString('hex'));
    expect(borrow.pqMessage).not.toBeNull();
    expect(borrow.pqMessage!.contractAddrHex).toBe(Buffer.from(addrUserPos.hash).toString('hex'));
    expect(borrow.pqMessage!.workchain).toBe(0);
    expect(borrow.pqMessage!.networkId).toBe(-239);
    expect(borrow.pqMessage!.leafIdx).toBe(leafIdx);
    expect(borrow.pqMessage!.validUntil).toBe(validUntil);

    const bs = parseBoc(borrow.bocHex).beginParse();
    expect(bs.loadUint(32)).toBe(0xae100012);
    expect(bs.loadUintBig(64)).toBe(opId);
    expect(bs.loadUintBig(128)).toBe(borrowAmount);
    expect(bs.loadAddress().equals(addrRecipient)).toBe(true);
    expect(bs.loadUintBig(128)).toBe(maxDebtShares);
    expect(bs.loadUint(32)).toBe(leafIdx);
    expect(bs.loadUint(32)).toBe(validUntil);
    const sigCell = bs.loadRef();
    const sigSlice = sigCell.beginParse();
    expect(sigSlice.loadUint(32)).toBe(99);
    const chainRoot = sigSlice.loadRef().beginParse();
    expect(bytesHex(chainRoot.loadBuffer(32))).toBe(bytesHex(sig.chains[0]));
    const authRoot = sigSlice.loadRef().beginParse();
    expect(bytesHex(authRoot.loadBuffer(32))).toBe(bytesHex(sig.authPath[0]));
    expect(sigSlice.remainingRefs).toBe(0);
    expect(sigSlice.remainingBits).toBe(0);
    const proofRef = bs.loadRef();
    expect(proofRef.equals(proof)).toBe(true);
    expect(bs.remainingBits).toBe(0);
    expect(bs.remainingRefs).toBe(0);

    // Signature cell matches direct packWotsSignatureCell.
    expect(packPqWotsSignatureCell(sig).equals(sigCell)).toBe(true);

    // ---- Withdraw Collateral (OP_POS_WITHDRAW_COL = 0xae100010) ----
    const wdColShares = 250_000_000n;
    const minOut = 100n;
    const wdCol = buildWithdrawColTx({
      marketId: 1,
      opId,
      amount: 0n,
      shares: wdColShares,
      owner: addrOwner,
      recipient: addrRecipient,
      userPositionAddress: addrUserPos,
      minAssetsOut: minOut,
      leafIdx,
      validUntil,
      signature: sig,
    });
    expect(wdCol.opcode).toBe(0xae100010);
    const expectedWdColHash = sha256Parts(
      u32Buf(0xae100010),
      u64Buf(opId),
      u128Buf(wdColShares),
      i8Buf(0),
      recipientHash,
      u128Buf(minOut)
    );
    expect(wdCol.payloadHashHex).toBe(expectedWdColHash.toString('hex'));
    const wcs = parseBoc(wdCol.bocHex).beginParse();
    expect(wcs.loadUint(32)).toBe(0xae100010);
    expect(wcs.loadUintBig(64)).toBe(opId);
    expect(wcs.loadUintBig(128)).toBe(wdColShares);
    expect(wcs.loadAddress().equals(addrRecipient)).toBe(true);
    expect(wcs.loadUintBig(128)).toBe(minOut);
    expect(wcs.loadUint(32)).toBe(leafIdx);
    expect(wcs.loadUint(32)).toBe(validUntil);
    expect(wcs.loadRef().equals(packPqWotsSignatureCell(sig))).toBe(true);
    expect(wcs.loadBit()).toBe(false); // no oracle proof attached
    expect(wcs.remainingBits).toBe(0);
    expect(wcs.remainingRefs).toBe(0);

    // ---- Withdraw Supply (OP_POS_WITHDRAW_SUP = 0xae100011) ----
    const wdSupShares = 400_000n;
    const wdSup = buildWithdrawSupTx({
      marketId: 2,
      opId,
      amount: wdSupShares,
      owner: addrOwner,
      recipient: addrRecipient,
      userPositionAddress: addrUserPos,
      minAssetsOut: 7n,
      leafIdx,
      validUntil,
      signature: sig,
    });
    expect(wdSup.opcode).toBe(0xae100011);
    const expectedWdSupHash = sha256Parts(
      u32Buf(0xae100011),
      u64Buf(opId),
      u128Buf(wdSupShares),
      i8Buf(0),
      recipientHash,
      u128Buf(7n)
    );
    expect(wdSup.payloadHashHex).toBe(expectedWdSupHash.toString('hex'));
    const wss = parseBoc(wdSup.bocHex).beginParse();
    expect(wss.loadUint(32)).toBe(0xae100011);
    expect(wss.loadUintBig(64)).toBe(opId);
    expect(wss.loadUintBig(128)).toBe(wdSupShares);
    expect(wss.loadAddress().equals(addrRecipient)).toBe(true);
    expect(wss.loadUintBig(128)).toBe(7n);
    expect(wss.loadUint(32)).toBe(leafIdx);
    expect(wss.loadUint(32)).toBe(validUntil);
    expect(wss.loadRef().equals(packPqWotsSignatureCell(sig))).toBe(true);
    expect(wss.remainingBits).toBe(0);
    expect(wss.remainingRefs).toBe(0);

    // ---- Emergency Exit (OP_POS_EMERGENCY_EXIT = 0xae100014) ----
    const exitShares = 600_000_000n;
    const exit = buildEmergencyExitTx({
      marketId: 0,
      opId,
      amount: 0n,
      shares: exitShares,
      owner: addrOwner,
      recipient: addrRecipient,
      userPositionAddress: addrUserPos,
      minAssetsOut: 55n,
      leafIdx,
      validUntil,
      signature: sig,
      isCol: true,
    });
    expect(exit.opcode).toBe(0xae100014);
    const expectedExitHash = sha256Parts(
      u32Buf(0xae100014),
      u64Buf(opId),
      Buffer.from([1]),
      u128Buf(exitShares),
      i8Buf(0),
      recipientHash,
      u128Buf(55n)
    );
    expect(exit.payloadHashHex).toBe(expectedExitHash.toString('hex'));
    const exs = parseBoc(exit.bocHex).beginParse();
    expect(exs.loadUint(32)).toBe(0xae100014);
    expect(exs.loadUintBig(64)).toBe(opId);
    expect(exs.loadBit()).toBe(true);
    expect(exs.loadUintBig(128)).toBe(exitShares);
    expect(exs.loadAddress().equals(addrRecipient)).toBe(true);
    expect(exs.loadUintBig(128)).toBe(55n);
    expect(exs.loadUint(32)).toBe(leafIdx);
    expect(exs.loadUint(32)).toBe(validUntil);
    expect(exs.loadRef().equals(packPqWotsSignatureCell(sig))).toBe(true);
    expect(exs.loadBit()).toBe(false);
    expect(exs.remainingBits).toBe(0);
    expect(exs.remainingRefs).toBe(0);

    // Unsigned preview still parses and embeds a zeroed placeholder signature cell.
    const preview = buildBorrowTx({
      marketId: 0,
      opId,
      amount: borrowAmount,
      owner: addrOwner,
      recipient: addrRecipient,
      userPositionAddress: addrUserPos,
      maxDebtShares,
      preview: true,
    });
    expect(preview.signed).toBe(false);
    const ps = parseBoc(preview.bocHex).beginParse();
    ps.skip(32 + 64 + 128 + 267 + 128 + 32 + 32);
    const previewSig = ps.loadRef().beginParse();
    expect(previewSig.loadUint(32)).toBe(0);
    expect(ps.loadRef().beginParse().remainingBits).toBe(0);
    expect(preview.payloadHashHex).toBe(borrow.payloadHashHex);
  });

  it('supports all 3 markets and all 7 actions, with deterministic BOCs and range validation', () => {
    expect(TX_MARKETS.map((m) => m.marketId)).toEqual([0, 1, 2]);
    expect(TX_MARKETS.map((m) => m.name)).toEqual(['TON / USDT', 'tsTON / USDT', 'tsTON / TON']);
    expect(getTxMarketConfig(0).lltvWad).toBe(770_000_000_000_000_000n);
    expect(getTxMarketConfig(1).lltvWad).toBe(750_000_000_000_000_000n);
    expect(getTxMarketConfig(2).lltvWad).toBe(940_000_000_000_000_000n);
    expect(getTxMarketConfig(0).hfTargetWad).toBe(1_050_000_000_000_000_000n);
    expect(getTxMarketConfig(2).hfTargetWad).toBe(1_030_000_000_000_000_000n);
    expect(TX_ACTIONS).toHaveLength(9);

    const expectedOpcode: Record<string, number> = {
      supply: 0x0f8a7ea5,
      deposit_col: 0x0f8a7ea5,
      repay: 0x0f8a7ea5,
      borrow: 0xae100012,
      withdraw_col: 0xae100010,
      withdraw_sup: 0xae100011,
      emergency_exit: 0xae100014,
      claim_refund: 0xae300001,
      wton_wrap: 0xae600001,
    };
    const sig = makeSig(11, 12);
    for (const market of TX_MARKETS) {
      for (const action of TX_ACTIONS) {
        const params = {
          marketId: market.marketId,
          action,
          opId: 1234n,
          amount: 100_000n,
          shares: 100_000n,
          owner: addrOwner,
          recipient: addrOwner,
          poolAddress: addrPool,
          userPositionAddress: addrUserPos,
          leafIdx: 5,
          validUntil: 2_000_000_000,
          signature:
            action === 'supply' ||
            action === 'deposit_col' ||
            action === 'repay' ||
            action === 'claim_refund' ||
            action === 'wton_wrap'
              ? null
              : sig,
          ...(action === 'wton_wrap' ? { wtonMasterAddress: addrPool } : {}),
        };
        const built = buildTransaction(params);
        expect(built.opcode).toBe(expectedOpcode[action]);
        expect(built.marketId).toBe(market.marketId);
        expect(built.marketName).toBe(market.name);
        expect(built.bocHex.length).toBeGreaterThan(20);
        expect(Buffer.from(built.bocBase64, 'base64').toString('hex')).toBe(built.bocHex);
        const cell = parseBoc(built.bocHex);
        const slice = cell.beginParse();
        expect(slice.loadUint(32)).toBe(expectedOpcode[action]);
        // Deterministic across repeated builds
        const again = buildTransaction(params);
        expect(again.bocHex).toBe(built.bocHex);
        expect(again.cell.hash().equals(cell.hash())).toBe(true);
      }
    }

    // Default placeholder addresses are deterministic Basechain addresses.
    for (const id of [0, 1, 2]) {
      expect(getDefaultPoolAddress(id).workChain).toBe(0);
      expect(getDefaultUserPositionAddress(id).workChain).toBe(0);
    }
    expect(getDefaultPoolAddress(0).equals(getDefaultPoolAddress(0))).toBe(true);
    expect(getDefaultPoolAddress(0).equals(getDefaultUserPositionAddress(0))).toBe(false);

    // Range / schema validation
    expect(() =>
      buildTransaction({ ...buildParamsBase(), marketId: 3 })
    ).toThrow(/marketId/);
    expect(() => buildSupplyTx({ marketId: 0, opId: 1n, amount: 0n, owner: addrOwner })).toThrow(
      /out of range/
    );
    expect(() =>
      buildWithdrawColTx({
        marketId: 0,
        opId: 1n,
        amount: 0n,
        shares: 0n,
        owner: addrOwner,
        leafIdx: 0,
        validUntil: 2_000_000_000,
      })
    ).toThrow(/out of range/);
    expect(() =>
      buildBorrowTx({
        marketId: 0,
        opId: 1n,
        amount: 1n,
        owner: addrOwner,
        leafIdx: 1 << 12,
        validUntil: 2_000_000_000,
      })
    ).toThrow(/leafIdx/);
    expect(() =>
      buildBorrowTx({
        marketId: 0,
        opId: 1n,
        amount: 1n,
        owner: addrOwner,
        leafIdx: 5,
        validUntil: 2_000_000_000,
        signature: { ...makeSig(), chains: makeSig().chains.slice(1) },
      })
    ).toThrow(/136 chains/);
    expect(() =>
      buildTransaction({ ...buildParamsBase(), workchain: -1 })
    ).toThrow(/Basechain|workchain 0/);

    function buildParamsBase() {
      return {
        marketId: 0,
        action: 'supply' as const,
        opId: 1n,
        amount: 10n,
        owner: addrOwner,
      };
    }
  });

  it('rejects masterchain (wc=-1) inputs and canonicalizes Basechain addresses in the wallet adapter', () => {
    expect(addrMaster.workChain).toBe(-1);
    const rawMaster = `-1:${'ab'.repeat(32)}`;
    expect(validateTonAddress(rawMaster).ok).toBe(false);
    const validation = validateTonAddress(addrMaster.toString());
    expect(validation.ok).toBe(false);
    if (!validation.ok) expect(validation.error).toMatch(/Basechain|workchain/);
    expect(() => canonicalizeTonAddress(rawMaster)).toThrow(/Basechain|workchain/);
    expect(() => canonicalizeTonAddress('not-an-address')).toThrow(/Invalid TON address/);

    const raw = addrOwner.toRawString();
    const friendly = addrOwner.toString({ bounceable: false, urlSafe: true });
    const fromRaw = canonicalizeTonAddress(raw);
    expect(fromRaw.raw).toBe(raw);
    expect(fromRaw.friendly).toBe(friendly);
    expect(fromRaw.workchain).toBe(0);
    expect(fromRaw.hashHex).toBe('11'.repeat(32));
    expect(canonicalizeTonAddress(friendly).raw).toBe(raw);
    expect(canonicalizeTonAddress(addrOwner.toString({ bounceable: true, urlSafe: true })).raw).toBe(
      raw
    );
    const roundTrip = validateTonAddress(fromRaw.friendly);
    expect(roundTrip.ok).toBe(true);

    // Builder rejects masterchain owner / recipient / pool / userPosition addresses
    expect(() =>
      buildSupplyTx({ marketId: 0, opId: 1n, amount: 10n, owner: addrMaster, poolAddress: addrPool })
    ).toThrow(/Basechain|workchain 0/);
    expect(() =>
      buildSupplyTx({
        marketId: 0,
        opId: 1n,
        amount: 10n,
        owner: addrOwner,
        poolAddress: addrMaster,
      })
    ).toThrow(/Basechain|workchain 0/);
    expect(() =>
      buildSupplyTx({
        marketId: 0,
        opId: 1n,
        amount: 10n,
        owner: addrOwner,
        recipient: addrMaster,
        poolAddress: addrPool,
      })
    ).toThrow(/Basechain|workchain 0/);
    expect(() =>
      buildBorrowTx({
        marketId: 0,
        opId: 1n,
        amount: 10n,
        owner: addrOwner,
        userPositionAddress: addrMaster,
      })
    ).toThrow(/Basechain|workchain 0/);

    // Wallet watch mode + injected TON Connect adapter detection
    const fakeProvider = {
      connected: true,
      account: { address: friendly },
      openModal: async () => undefined,
      disconnect: async () => undefined,
      sendTransaction: async () => ({ boc: 'te6cc' }),
    };
    expect(detectInjectedTonConnect({ ton: fakeProvider })).toBe(fakeProvider);
    expect(detectInjectedTonConnect({ tonConnectUI: fakeProvider })).toBe(fakeProvider);
    expect(detectInjectedTonConnect({})).toBeNull();

    const adapter = createWalletAdapter({ win: { tonConnectUI: fakeProvider } });
    expect(adapter.tonConnectAvailable).toBe(true);
    const watched = adapter.connectWatch(raw);
    expect(watched.raw).toBe(raw);
    expect(adapter.mode).toBe('watch');
    expect(adapter.address?.friendly).toBe(friendly);
    adapter.disconnect();
    expect(adapter.connected).toBe(false);

    const watchOnly = createWalletAdapter({ win: {} });
    expect(watchOnly.tonConnectAvailable).toBe(false);
    const request = toTonConnectRequest({
      destination: addrPool.toRawString(),
      amountNano: 250_000_000n,
      payloadBase64: 'te6cc',
    });
    expect(request.messages[0].amount).toBe('250000000');
    expect(request.messages[0].address).toBe(
      addrPool.toString({ bounceable: true, urlSafe: true })
    );
    expect(request.messages[0].payload).toBe('te6cc');
  });

  it('AUD2-L4 forces BrowserBuffer through @ton/core Cell.toBoc() and txBuilder with Node parity', () => {
    // BrowserBuffer parity edge cases.
    expect(BrowserBuffer.from('ab!cd', 'base64').toString('hex')).toBe(
      Buffer.from('ab!cd', 'base64').toString('hex')
    );
    expect(BrowserBuffer.from('abzz', 'hex').toString('hex')).toBe(
      Buffer.from('abzz', 'hex').toString('hex')
    );
    expect(BrowserBuffer.byteLength('hello', 'utf8')).toBe(5);
    expect(BrowserBuffer.byteLength('abcd', 'base64')).toBe(3);
    expect(BrowserBuffer.allocUnsafe(4).length).toBe(4);
    const bb = BrowserBuffer.from('abcdef');
    expect(bb.toString('utf8', -3)).toBe(Buffer.from('abcdef').toString('utf8', -3));
    expect(bb.toString('utf8', 0, -1)).toBe(Buffer.from('abcdef').toString('utf8', 0, -1));
    expect(bb.subarray(-3).toString()).toBe('def');
    expect(bb.slice(-3, -1).toString()).toBe('de');
    expect(() => bb.readUInt8(-1)).toThrow(RangeError);
    expect(() => bb.copy(BrowserBuffer.alloc(2), 0, -1)).toThrow(RangeError);
    expect(() => bb.writeUInt8(256)).toThrow(RangeError);

    const owner = new Address(0, Buffer.from('11'.repeat(32), 'hex'));
    const recipient = new Address(0, Buffer.from('22'.repeat(32), 'hex'));
    const pool = new Address(0, Buffer.from('33'.repeat(32), 'hex'));
    const userPos = new Address(0, Buffer.from('44'.repeat(32), 'hex'));
    const toHex = (bytes: Uint8Array): string =>
      Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    const runBuild = () => {
      const cell = beginCell()
        .storeUint(0x12345678, 32)
        .storeCoins(123456789n)
        .storeAddress(owner)
        .storeAddress(recipient)
        .storeBuffer(Buffer.from('abcdef', 'base64'))
        .endCell();
      const deposit = buildDepositColTx({
        marketId: 0,
        opId: 42n,
        amount: 1_500_000n,
        owner,
        recipient,
        poolAddress: pool,
      });
      const borrow = buildBorrowTx({
        marketId: 1,
        opId: 43n,
        amount: 500_000_000n,
        owner,
        recipient,
        userPositionAddress: userPos,
        maxDebtShares: 123n,
        leafIdx: 5,
        validUntil: 2_000_000_000,
        preview: true,
      });
      return {
        cellHash: toHex(cell.hash()),
        cellBoc: toHex(cell.toBoc()),
        depositBoc: deposit.bocHex,
        depositBase64: deposit.bocBase64,
        depositHash: deposit.payloadHashHex,
        borrowBoc: borrow.bocHex,
        borrowBase64: borrow.bocBase64,
        borrowHash: borrow.payloadHashHex,
      };
    };

    const nodeResult = runBuild();
    const originalBuffer = (globalThis as { Buffer?: unknown }).Buffer;
    try {
      (globalThis as { Buffer?: unknown }).Buffer = BrowserBuffer;
      expect((globalThis as { Buffer?: unknown }).Buffer).toBe(BrowserBuffer);
      const shimResult = runBuild();
      expect(shimResult).toEqual(nodeResult);
      const rawCell = beginCell()
        .storeAddress(owner)
        .storeUint(0xdeadbeef, 32)
        .endCell();
      expect(toHex(rawCell.toBoc())).toMatch(/^b5ee9c72/);
    } finally {
      (globalThis as { Buffer?: unknown }).Buffer = originalBuffer;
    }
    expect((globalThis as { Buffer?: unknown }).Buffer).toBe(originalBuffer);
    // Restored Node Buffer still matches.
    expect(runBuild()).toEqual(nodeResult);
  });

  it('computes exact C1 HF simulator parity (effectiveColShares = colShares + pendingWdCol)', () => {
    const S = 1_000_000n;
    const basePool: SimPoolState = {
      marketId: 0,
      cTotal: 200n * 10n ** 9n,
      cShares: 200n * 10n ** 9n * S,
      bTotal: 1000n * 10n ** 6n,
      bShares: 1000n * 10n ** 6n * S,
    };
    const basePosition: SimPositionState = {
      marketId: 0,
      colShares: 60n * 10n ** 9n * S,
      supShares: 0n,
      debtShares: 300n * 10n ** 6n * S,
      pendingWdCol: 60n * 10n ** 9n * S,
      pendingWdSup: 0n,
    };
    const prices: SimPrices = { colPriceWad: 5n * WAD, loanPriceWad: WAD };
    const baseParams = {
      marketId: 0,
      pool: basePool,
      position: basePosition,
      prices,
    };

    // C1: 60 actual + 60 pending collateral shares -> effective 120 TON.
    const baseline = simulateHealthFactor(baseParams);
    expect(baseline.current.effectiveColShares).toBe(120n * 10n ** 9n * S);
    expect(baseline.current.colAssets).toBe(120n * 10n ** 9n);
    expect(baseline.current.freeColAssets).toBe(60n * 10n ** 9n);
    expect(baseline.current.debtAssets).toBe(300n * 10n ** 6n);
    expect(baseline.current.healthFactorWad).toBe(1_540_000_000_000_000_000n);
    expect(baseline.current.isLiquidatable).toBe(false);
    expect(baseline.current.lltvWad).toBe(770_000_000_000_000_000n);
    expect(baseline.current.hfTargetWad).toBe(1_050_000_000_000_000_000n);
    expect(baseline.current.maxBorrowAtHfTarget).toBe(140_000_000n);
    expect(baseline.simulated.healthFactorWad).toBe(baseline.current.healthFactorWad);
    expect(baseline.hfDeltaWad).toBe(0n);
    expect(baseline.current.liquidationDropBps).not.toBeNull();
    expect(baseline.current.liquidationDropBps!).toBeGreaterThan(3000);
    expect(baseline.current.liquidationDropBps!).toBeLessThan(4000);

    // Without pendingWdCol the same position would be liquidatable (HF 0.77).
    const withoutPending = simulateHealthFactor({
      ...baseParams,
      position: { ...basePosition, pendingWdCol: 0n },
    });
    expect(withoutPending.current.effectiveColShares).toBe(60n * 10n ** 9n * S);
    expect(withoutPending.current.healthFactorWad).toBe(770_000_000_000_000_000n);
    expect(withoutPending.current.isLiquidatable).toBe(true);

    // Price-drop 20%: HF 1.54 * 0.8 = 1.232 exactly.
    const drop = simulateHealthFactor({ ...baseParams, priceDropPct: 20 });
    expect(drop.priceDropBps).toBe(2000);
    expect(drop.simulated.colPriceWad).toBe(4n * WAD);
    expect(drop.simulated.healthFactorWad).toBe(1_232_000_000_000_000_000n);
    expect(drop.current.healthFactorWad).toBe(1_540_000_000_000_000_000n);

    // Borrow 40 USDT -> debt 340 USDT, HF = floor(462 / 340 * WAD).
    const borrowAction: HfSimAction = { type: 'borrow', amount: 40n * 10n ** 6n };
    const borrowed = simulateHealthFactor({ ...baseParams, action: borrowAction });
    expect(borrowed.simulated.debtAssets).toBe(340n * 10n ** 6n);
    expect(borrowed.simulated.debtShares).toBe(340n * 10n ** 6n * S);
    expect(borrowed.simulated.healthFactorWad).toBe((462n * WAD) / 340n);
    expect(borrowed.hfDeltaWad).toBeLessThan(0n);

    // Repay 100 USDT -> debt 200 USDT, HF 2.31 exactly.
    const repaid = simulateHealthFactor({
      ...baseParams,
      action: { type: 'repay', amount: 100n * 10n ** 6n },
    });
    expect(repaid.simulated.debtAssets).toBe(200n * 10n ** 6n);
    expect(repaid.simulated.healthFactorWad).toBe(2_310_000_000_000_000_000n);
    expect(repaid.hfDeltaWad).toBeGreaterThan(0n);

    // Deposit 50 TON collateral -> effective 170 TON, HF = floor(654.5*WAD / 300).
    const deposited = simulateHealthFactor({
      ...baseParams,
      action: { type: 'deposit_col', amount: 50n * 10n ** 9n },
    });
    expect(deposited.simulated.effectiveColShares).toBe(170n * 10n ** 9n * S);
    expect(deposited.simulated.colAssets).toBe(170n * 10n ** 9n);
    expect(deposited.simulated.healthFactorWad).toBe(
      (654_500_000_000_000_000_000n * WAD) / (300n * WAD)
    );

    // Withdraw 30 TON free collateral shares -> effective 90 TON, HF 1.155 exactly.
    const withdrawn = simulateHealthFactor({
      ...baseParams,
      action: { type: 'withdraw_col', shares: 30n * 10n ** 9n * S },
    });
    expect(withdrawn.current.effectiveColShares).toBe(120n * 10n ** 9n * S);
    expect(withdrawn.simulated.effectiveColShares).toBe(90n * 10n ** 9n * S);
    expect(withdrawn.simulated.healthFactorWad).toBe(1_155_000_000_000_000_000n);
    expect(() =>
      simulateHealthFactor({
        ...baseParams,
        action: { type: 'withdraw_col', shares: 61n * 10n ** 9n * S },
      })
    ).toThrow(/exceed free colShares/);

    // Supply withdraw does not change HF directly; full repay gives infinite HF.
    const supWithdraw = simulateHealthFactor({
      ...baseParams,
      position: { ...basePosition, supShares: 5n },
      action: { type: 'withdraw_sup', shares: 1n },
    });
    expect(supWithdraw.simulated.healthFactorWad).toBe(baseline.current.healthFactorWad);
    const fullRepay = simulateHealthFactor({
      ...baseParams,
      action: { type: 'repay', amount: 10_000n * 10n ** 6n },
    });
    expect(fullRepay.simulated.debtAssets).toBe(0n);
    expect(fullRepay.simulated.healthFactorWad).toBe(HF_INFINITY_WAD);
    expect(fullRepay.current.isLiquidatable).toBe(false);

    // Market 2 uses its own dynamic LLTV=94% and HF_target=103%.
    const m2Pool: SimPoolState = {
      marketId: 2,
      cTotal: 200n * 10n ** 9n,
      cShares: 200n * 10n ** 9n * S,
      bTotal: 100n * 10n ** 9n,
      bShares: 100n * 10n ** 9n * S,
    };
    const m2Pos: SimPositionState = {
      marketId: 2,
      colShares: 100n * 10n ** 9n * S,
      supShares: 0n,
      debtShares: 50n * 10n ** 9n * S,
      pendingWdCol: 0n,
      pendingWdSup: 0n,
    };
    const m2 = simulateHf({
      marketId: 2,
      pool: m2Pool,
      position: m2Pos,
      prices: { colPriceWad: 5_400_000_000_000_000_000n, loanPriceWad: 5n * WAD },
    });
    expect(m2.current.lltvWad).toBe(940_000_000_000_000_000n);
    expect(m2.current.hfTargetWad).toBe(1_030_000_000_000_000_000n);
    expect(m2.current.healthFactorWad).toBe(2_030_400_000_000_000_000n);

    // Share/asset conversion helpers match on-chain directed rounding.
    expect(txToAssetsFloor(1_000_000n, 1_000n, 3_000_001n)).toBe(250n);
    expect(txToAssetsCeil(1_000_000n, 1_000n, 3_000_001n)).toBe(251n);
    expect(txToSharesFloor(250n, 1_000n, 3_000_001n)).toBeGreaterThanOrEqual(0n);
    expect(txToSharesCeil(251n, 1_000n, 3_000_001n)).toBeGreaterThanOrEqual(0n);
  });
});

// ============================================================
// TMA Test Web App — Static XSS / CSP / seed-persistence guard
// ============================================================

describe('TMA Test Web App Static XSS / CSP / Seed Guard', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');

  function walkFiles(dir: string): string[] {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walkFiles(full));
      else if (entry.isFile()) out.push(full);
    }
    return out.sort();
  }

  const allFiles = walkFiles(tmaRoot);
  const textFiles = allFiles.filter((file) => !/\.(wasm|woff2)$/i.test(file));

  it('contains zero dangerous DOM/code sinks across every file under src/tma', () => {
    expect(textFiles.length).toBeGreaterThan(8);
    const bannedPatterns = [
      /innerHTML/i,
      /outerHTML/i,
      /insertAdjacentHTML/i,
      /document\.write/i,
      /eval\s*\(/,
      /new\s+Function/i,
    ];
    for (const file of textFiles) {
      const text = fs.readFileSync(file, 'utf8');
      for (const pattern of bannedPatterns) {
        expect({ file: path.relative(tmaRoot, file), pattern: String(pattern), hit: pattern.test(text) }).toEqual({
          file: path.relative(tmaRoot, file),
          pattern: String(pattern),
          hit: false,
        });
      }
    }
  });

  it('enforces strict CSP in index.html with no inline script or on* attributes', () => {
    const htmlFiles = allFiles.filter((file) => file.endsWith('.html'));
    expect(htmlFiles).toContain(path.join(tmaRoot, 'index.html'));
    for (const file of htmlFiles) {
      const html = fs.readFileSync(file, 'utf8');
      expect(html).not.toMatch(/<script\b(?![^>]*\bsrc=)[^>]*>/i);
      expect(html).not.toMatch(/\son[a-z][a-z0-9_-]*\s*=/i);
    }

    const html = fs.readFileSync(path.join(tmaRoot, 'index.html'), 'utf8');
    expect(html).toContain('http-equiv="Content-Security-Policy"');
    expect(html).toContain("default-src 'self'");
    expect(html).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(html).toContain("style-src 'self'");
    expect(html).not.toContain("'unsafe-inline'");
    expect(html).not.toContain("'unsafe-eval'");

    const cspMatch = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/);
    expect(cspMatch).not.toBeNull();
    const directives = new Map<string, string[]>();
    for (const part of cspMatch![1].split(';')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const tokens = trimmed.split(/\s+/);
      directives.set(tokens[0], tokens.slice(1));
    }
    expect(directives.get('default-src')).toEqual(["'self'"]);
    expect(directives.get('script-src')).toEqual(["'self'", "'wasm-unsafe-eval'"]);
    expect(directives.get('style-src')).toEqual(["'self'"]);
    expect(directives.get('object-src')).toEqual(["'none'"]);
    expect(directives.get('base-uri')).toEqual(["'self'"]);
    const connect = directives.get('connect-src') ?? [];
    expect(connect).toContain("'self'");
    const allowedConnect = new Set(["'self'", 'https:']);
    for (const token of connect) expect(allowedConnect.has(token)).toBe(true);
    expect(html).not.toMatch(/connect-src[^;]*\s\*\s*(;|$)/);
  });

  it('persists no plaintext PQ seed and keeps commit-before-sign in the keystore', () => {
    const main = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    expect(main).not.toContain('sessionStorage');
    expect(main).not.toContain('indexedDB');
    expect(main).not.toContain('masterSeedHex');
    expect(main).not.toContain('master_seed');
    expect(main).not.toContain('.setItem(');
    expect(main).toContain('AegisPqKeystoreVault');
    expect(main).toContain('keystoreVault.saveKeystore(updated)');
    expect(main).toContain('FourSlotLeafTracker');
    expect(main).toContain('EncryptedKeystoreVault');

    const pq = fs.readFileSync(path.join(tmaRoot, 'src/pqKeystore.ts'), 'utf8');
    expect(pq).toContain('Refusing to persist plaintext seed material');
    const fnStart = pq.indexOf('export async function signWithAegisPqKeystore');
    expect(fnStart).toBeGreaterThan(-1);
    const fnBody = pq.slice(fnStart);
    const commitPos = fnBody.indexOf('await params.commit(updatedKeystore)');
    const signPos = fnBody.indexOf('wasm.signWots(');
    expect(commitPos).toBeGreaterThan(-1);
    expect(signPos).toBeGreaterThan(-1);
    expect(commitPos).toBeLessThan(signPos);
  });
});

// ============================================================
// TMA Test Web App — ProtocolRegistry client + V1 -> V2 migration fixture
// ============================================================

describe('TMA ProtocolRegistry Client & V1→V2 Migration Fixture', () => {
  const ADDR_A = `0:${'11'.repeat(32)}`;
  const ADDR_B = `0:${'22'.repeat(32)}`;
  const ADDR_C = `0:${'33'.repeat(32)}`;
  const HASH_A = 'a'.repeat(64);
  const HASH_B = 'b'.repeat(64);
  const MASTER_ADDR = `-1:${'55'.repeat(32)}`;
  const MASTER_FRIENDLY = new Address(-1, Buffer.from('55'.repeat(32), 'hex')).toString({
    bounceable: true,
    urlSafe: true,
  });

  function jsonResponse(
    body: unknown,
    opts: { status?: number; rawText?: string } = {}
  ): { ok: boolean; status: number; text: () => Promise<string> } {
    const status = opts.status ?? 200;
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => (opts.rawText !== undefined ? opts.rawText : JSON.stringify(body)),
    };
  }

  function makeRegistryPayload(): Record<string, unknown> {
    return {
      protocolVersion: 2,
      minClientVersion: 1,
      guardianAddr: ADDR_A,
      oracleAddr: ADDR_B,
      wtonMasterAddr: ADDR_C,
      markets: [
        {
          marketId: 0,
          activeVersion: 2,
          activePoolAddr: ` ${ADDR_B} `,
          activeCodeHash: HASH_A.toUpperCase(),
          sunsetVersion: 1,
          sunsetPoolAddr: ADDR_A,
          migrationDeadline: 1_850_000_000,
        },
        {
          marketId: 1,
          activeVersion: 2,
          activePoolAddr: ADDR_C,
          activeCodeHash: HASH_B,
          sunsetVersion: 0,
          sunsetPoolAddr: '',
          migrationDeadline: 0,
        },
      ],
    };
  }

  it('fetches and parses /api/v1/registry with strict Basechain + 64-hex validation', async () => {
    const calls: Array<{ url: string; init?: any }> = [];
    const client = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async (url, init) => {
        calls.push({ url, init });
        return jsonResponse(makeRegistryPayload());
      },
    });
    const registry = await client.fetchRegistry();
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe('https://indexer.example.com/api/v1/registry');
    expect(calls[0].init.method).toBe('GET');
    expect(calls[0].init.headers.Accept).toBe('application/json');
    expect(registry).toEqual({
      protocolVersion: 2,
      minClientVersion: 1,
      guardianAddr: ADDR_A,
      oracleAddr: ADDR_B,
      wtonMasterAddr: ADDR_C,
      markets: [
        {
          marketId: 0,
          activeVersion: 2,
          activePoolAddr: ADDR_B,
          activeCodeHash: HASH_A,
          sunsetVersion: 1,
          sunsetPoolAddr: ADDR_A,
          migrationDeadline: 1_850_000_000,
        },
        {
          marketId: 1,
          activeVersion: 2,
          activePoolAddr: ADDR_C,
          activeCodeHash: HASH_B,
          sunsetVersion: 0,
          sunsetPoolAddr: '',
          migrationDeadline: 0,
        },
      ],
    });

    // AUD2-L6: Rust indexer returns {configured:false, guardianAddr:null, ...}
    // when no ProtocolRegistry is configured -> parser returns null so the TMA
    // disables migration cleanly without an error banner.
    const empty = parseProtocolRegistryResponse({
      configured: false,
      protocolVersion: 0,
      minClientVersion: 0,
      guardianAddr: null,
      oracleAddr: null,
      wtonMasterAddr: null,
      entryCount: 0,
      markets: [],
    });
    expect(empty).toBeNull();
    const unconfiguredClient = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () =>
        jsonResponse({
          configured: false,
          protocolVersion: 0,
          minClientVersion: 0,
          guardianAddr: null,
          oracleAddr: null,
          wtonMasterAddr: null,
          entryCount: 0,
          markets: [],
        }),
    });
    await expect(unconfiguredClient.fetchRegistry()).resolves.toBeNull();

    // Empty optional registry addresses are still permitted for configured registries.
    const partial = parseProtocolRegistryResponse({
      protocolVersion: 2,
      minClientVersion: 1,
      guardianAddr: '',
      oracleAddr: '',
      wtonMasterAddr: '',
      markets: [],
    });
    expect(partial).not.toBeNull();
    if (!partial) throw new Error('expected non-null registry response');
    expect(partial.markets).toEqual([]);
    expect(partial.guardianAddr).toBe('');

    // Direct market parser normalizes friendly Basechain addresses and code hashes.
    const friendlyB = new Address(0, Buffer.from('22'.repeat(32), 'hex')).toString({
      bounceable: false,
      urlSafe: true,
    });
    const parsedMarket = parseRegistryMarket({
      marketId: 1,
      activeVersion: 2,
      activePoolAddr: friendlyB,
      activeCodeHash: HASH_B.toUpperCase(),
      sunsetVersion: 0,
      sunsetPoolAddr: '',
      migrationDeadline: 0,
    });
    expect(parsedMarket.activePoolAddr).toBe(friendlyB);
    expect(parsedMarket.activeCodeHash).toBe(HASH_B);
  });

  it('rejects malformed registry payloads, masterchain addresses, and bad code hashes', async () => {
    const expectReject = async (payload: unknown, pattern?: RegExp) => {
      const client = new AegisIndexerClient({
        baseUrl: 'http://localhost:8080',
        fetchFn: async () => jsonResponse(payload),
      });
      if (pattern) {
        await expect(client.fetchRegistry()).rejects.toThrow(pattern);
      } else {
        await expect(client.fetchRegistry()).rejects.toMatchObject({ code: 'invalid_schema' });
      }
    };

    await expectReject(null);
    await expectReject({ ...makeRegistryPayload(), markets: 'not-an-array' }, /markets must be an array/);
    await expectReject({ ...makeRegistryPayload(), protocolVersion: '2' }, /protocolVersion/);
    await expectReject({ ...makeRegistryPayload(), minClientVersion: -1 }, /minClientVersion/);

    const base = makeRegistryPayload();
    const markets = base.markets as Array<Record<string, unknown>>;

    // Basechain wc=0 enforcement on every address field (non-empty).
    await expectReject(
      {
        ...base,
        markets: [{ ...markets[0], activePoolAddr: MASTER_ADDR }],
      },
      /Basechain|wc=0/
    );
    await expectReject(
      {
        ...base,
        markets: [{ ...markets[0], sunsetPoolAddr: MASTER_FRIENDLY }],
      },
      /Basechain|wc=0/
    );
    await expectReject({ ...base, guardianAddr: MASTER_FRIENDLY }, /Basechain|wc=0/);
    await expectReject({ ...base, oracleAddr: 'not-an-address' }, /Basechain|wc=0/);
    await expectReject({ ...base, wtonMasterAddr: MASTER_ADDR }, /Basechain|wc=0/);

    // 64-hex codeHash validation.
    for (const badHash of ['', 'abcd', 'z'.repeat(64), HASH_A.slice(0, 63), `${HASH_A}0`]) {
      await expectReject(
        { ...base, markets: [{ ...markets[0], activeCodeHash: badHash }] },
        /codeHash|32-byte hex/
      );
    }

    // Cross-field consistency + uniqueness checks.
    await expectReject(
      {
        ...base,
        markets: [{ ...markets[0], sunsetVersion: 1, sunsetPoolAddr: '' }],
      },
      /sunsetPoolAddr is required/
    );
    await expectReject(
      {
        ...base,
        markets: [{ ...markets[0], sunsetVersion: 0, sunsetPoolAddr: ADDR_A }],
      },
      /sunsetVersion must be > 0/
    );
    await expectReject({
      ...base,
      markets: [{ ...markets[0] }, { ...markets[0] }],
    }, /duplicate registry marketId/);

    // Non-finite numeric field from hostile JSON.
    const rawInfinity = JSON.stringify(base).replace('"protocolVersion":2', '"protocolVersion":1e999');
    const infiniteClient = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse(null as unknown, { rawText: rawInfinity }),
    });
    await expect(infiniteClient.fetchRegistry()).rejects.toThrow(/finite number/);

    // HTTP 404 on older indexers degrades gracefully to null; other HTTP errors propagate.
    const older = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse({ error: 'not_found' }, { status: 404 }),
    });
    expect(await older.fetchRegistry()).toBeNull();

    const broken = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse({ error: 'boom' }, { status: 500 }),
    });
    await expect(broken.fetchRegistry()).rejects.toThrow(/HTTP 500/);
    await expect(broken.fetchRegistry()).rejects.toMatchObject({ code: 'http_error', status: 500 });
  });

  it('parses optional market caps, sunsetMode and SecurityGuards on /api/v1/markets', async () => {
    const baseMarket = DEMO_MARKETS_RESPONSE.markets[0];
    const parsed = parseMarketTelemetry({
      ...baseMarket,
      maxSupplyCap: '123456789',
      maxColCap: '987654321',
      sunsetMode: true,
      securityGuards: {
        maxPriceJumpBps: '1500',
        maxSingleBorrow: 5000,
        maxSingleWithdraw: '100000',
        badDebtAutoPauseBps: 500,
      },
    });
    expect(parsed.maxSupplyCap).toBe('123456789');
    expect(parsed.maxColCap).toBe('987654321');
    expect(parsed.sunsetMode).toBe(true);
    expect(parsed.securityGuards).toEqual({
      maxPriceJumpBps: 1500,
      maxSingleBorrow: '5000',
      maxSingleWithdraw: '100000',
      badDebtAutoPauseBps: 500,
    });
    const metrics = computeMarketMetrics(parsed);
    expect(metrics.sunsetMode).toBe(true);
    expect(metrics.sunset).toBe(true);
    expect(metrics.maxSupplyCap).toBe('123456789');
    expect(metrics.maxColCap).toBe('987654321');
    expect(metrics.securityGuards?.maxPriceJumpBps).toBe(1500);
    expect(metrics.securityGuards?.maxSingleBorrow).toBe('5000');
    expect(metrics.securityGuards?.maxSingleWithdraw).toBe('100000');
    expect(metrics.securityGuards?.badDebtAutoPauseBps).toBe(500);

    // Demo markets carry the guards + caps fixture fields.
    for (const market of DEMO_MARKETS_RESPONSE.markets) {
      expect(market.maxSupplyCap).toMatch(/^[0-9]+$/);
      expect(market.maxColCap).toMatch(/^[0-9]+$/);
      expect(market.sunsetMode).toBe(false);
      expect(market.securityGuards?.maxPriceJumpBps).toBe(1500);
    }

    // Malformed optional fields are rejected.
    expect(() =>
      parseMarketTelemetry({ ...baseMarket, maxSupplyCap: '-1' })
    ).toThrow(/maxSupplyCap/);
    expect(() =>
      parseMarketTelemetry({ ...baseMarket, maxColCap: 'not-a-number' })
    ).toThrow(/maxColCap/);
    expect(() =>
      parseMarketTelemetry({ ...baseMarket, sunsetMode: 'yes' })
    ).toThrow(/sunsetMode/);
    expect(() =>
      parseMarketTelemetry({ ...baseMarket, securityGuards: [] })
    ).toThrow(/securityGuards/);
    expect(() =>
      parseMarketTelemetry({
        ...baseMarket,
        securityGuards: { maxPriceJumpBps: 10_001 },
      })
    ).toThrow(/10000/);
    expect(() =>
      parseMarketTelemetry({
        ...baseMarket,
        securityGuards: { maxSingleBorrow: '-5' },
      })
    ).toThrow(/maxSingleBorrow/);
    expect(parseSecurityGuardsTelemetry(undefined)).toBeUndefined();
    expect(() => parseSecurityGuardsTelemetry({ maxSingleWithdraw: 'NaN' })).toThrow(
      /maxSingleWithdraw/
    );

    // End-to-end /api/v1/markets parse preserves the extended fields.
    const client = new AegisIndexerClient({
      baseUrl: 'http://localhost:8080',
      fetchFn: async () => jsonResponse(DEMO_MARKETS_RESPONSE),
    });
    const marketsResp = await client.getMarkets();
    expect(marketsResp).toEqual(DEMO_MARKETS_RESPONSE);
  });

  it('provides a toggleable deterministic Demo Mode V1 Sunset → V2 Upgrade fixture', async () => {
    const demo = createIndexerClient({ mode: 'demo' });
    const baseRegistry = await demo.fetchRegistry();
    expect(baseRegistry).toEqual(DEMO_REGISTRY);
    expect(baseRegistry!.markets).toHaveLength(3);
    expect(baseRegistry!.markets.every((m) => m.sunsetPoolAddr === '')).toBe(true);
    expect(hasUpgradeAvailable(baseRegistry)).toBe(false);

    const upgraded = createIndexerClient({ mode: 'demo', simulateV1SunsetUpgrade: true });
    const upgradeRegistry = await upgraded.fetchRegistry();
    expect(upgradeRegistry).toEqual(DEMO_REGISTRY_UPGRADE);
    expect(upgradeRegistry!.markets).toHaveLength(3);
    for (const market of upgradeRegistry!.markets) {
      expect(market.sunsetVersion).toBe(1);
      expect(market.activeVersion).toBe(2);
      expect(market.sunsetPoolAddr).toMatch(/^0:[0-9a-f]{64}$/);
      expect(market.activePoolAddr).toMatch(/^0:[0-9a-f]{64}$/);
      expect(market.sunsetPoolAddr).not.toBe(market.activePoolAddr);
      expect(market.activeCodeHash).toMatch(/^[0-9a-f]{64}$/);
      expect(market.activeCodeHash).not.toBe('0'.repeat(64));
      expect(market.migrationDeadline).toBe(DEMO_MIGRATION_DEADLINE);
    }
    expect(hasUpgradeAvailable(upgradeRegistry)).toBe(true);
    expect(hasUpgradeAvailable(null, true)).toBe(true);
    expect(selectUpgradeRegistryMarkets(upgradeRegistry)).toHaveLength(3);
    expect(collectUpgradeMarkets(upgradeRegistry).every((v) => v.verified !== null)).toBe(true);

    // Instance-level toggle flips the offline fixture without a backend.
    const toggled = createIndexerClient({ mode: 'demo' });
    expect(await toggled.fetchRegistry()).toEqual(DEMO_REGISTRY);
    toggled.setSimulateV1SunsetUpgrade?.(true);
    expect(await toggled.fetchRegistry()).toEqual(DEMO_REGISTRY_UPGRADE);
    toggled.setSimulateV1SunsetUpgrade?.(false);
    expect(await toggled.fetchRegistry()).toEqual(DEMO_REGISTRY);

    // Fixtures are defensive copies and the factory returns fresh objects.
    const copy = await upgraded.fetchRegistry();
    copy!.markets[0].activePoolAddr = `0:${'ff'.repeat(32)}`;
    expect((await upgraded.fetchRegistry())!.markets[0].activePoolAddr).not.toBe(
      `0:${'ff'.repeat(32)}`
    );
    const fresh = createDemoV1SunsetUpgradeRegistry();
    expect(fresh).toEqual(DEMO_REGISTRY_UPGRADE);
    expect(fresh).not.toBe(DEMO_REGISTRY_UPGRADE);
  });
});

// ============================================================
// TMA Test Web App — V1 -> V2 Migration Assistant BOC builders
// ============================================================

describe('TMA V1→V2 Migration Assistant (migrationPanel.ts)', () => {
  const addrOwner = new Address(0, Buffer.from('55'.repeat(32), 'hex'));
  const addrV1Pool = new Address(0, Buffer.from('61'.repeat(32), 'hex'));
  const addrV2Pool = new Address(0, Buffer.from('62'.repeat(32), 'hex'));
  const addrV1UserPos = new Address(0, Buffer.from('63'.repeat(32), 'hex'));
  const addrMaster = new Address(-1, Buffer.from('55'.repeat(32), 'hex'));
  const V2_CODE_HASH = '9c'.repeat(32);

  function makeMarket(overrides: Record<string, unknown> = {}) {
    return {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: addrV2Pool.toRawString(),
      activeCodeHash: V2_CODE_HASH,
      sunsetVersion: 1,
      sunsetPoolAddr: addrV1Pool.toRawString(),
      migrationDeadline: DEMO_MIGRATION_DEADLINE,
      ...overrides,
    };
  }

  function parseBoc(hex: string): Cell {
    const cells = Cell.fromBoc(Buffer.from(hex, 'hex'));
    expect(cells).toHaveLength(1);
    return cells[0];
  }

  it('strictly enforces non-zero 64-hex codeHash and Basechain wc=0 pool addresses', () => {
    const verified = verifyRegistryMarket(makeMarket() as any);
    expect(verified.marketId).toBe(0);
    expect(verified.sunsetVersion).toBe(1);
    expect(verified.activeVersion).toBe(2);
    expect(verified.v1PoolAddr).toBe(addrV1Pool.toRawString());
    expect(verified.v2PoolAddr).toBe(addrV2Pool.toRawString());
    expect(verified.v2CodeHash).toBe(V2_CODE_HASH);
    expect(verified.migrationDeadline).toBe(DEMO_MIGRATION_DEADLINE);

    // Friendly Basechain addresses are accepted and canonicalized to raw.
    const friendlyV2 = addrV2Pool.toString({ bounceable: false, urlSafe: true });
    expect(verifyRegistryMarket(makeMarket({ activePoolAddr: friendlyV2 }) as any).v2PoolAddr).toBe(
      addrV2Pool.toRawString()
    );
    // Uppercase hex codeHash is normalized to lowercase.
    expect(
      verifyRegistryMarket(makeMarket({ activeCodeHash: V2_CODE_HASH.toUpperCase() }) as any)
        .v2CodeHash
    ).toBe(V2_CODE_HASH);

    // Non-zero 64-hex codeHash assertions.
    expect(assertNonZeroCodeHash(V2_CODE_HASH)).toBe(V2_CODE_HASH);
    for (const badHash of [
      '0'.repeat(64),
      `${'0'.repeat(62)}00`,
      'a'.repeat(63),
      'a'.repeat(65),
      'g'.repeat(64),
      '',
      42 as unknown as string,
      null as unknown as string,
    ]) {
      expect(() => assertNonZeroCodeHash(badHash)).toThrow(/codeHash|64 hex|non-zero/);
      let caught: unknown = null;
      try {
        verifyRegistryMarket(makeMarket({ activeCodeHash: badHash }) as any);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(MigrationPanelError);
      expect((caught as Error).message).toMatch(/codeHash|64 hex|non-zero/);
      expect(() =>
        buildMigrationStep2DepositTx({
          registryMarket: makeMarket({ activeCodeHash: badHash }) as any,
          asset: 'sup',
          opId: 1n,
          amount: 10n,
          owner: addrOwner,
        })
      ).toThrow(/codeHash|64 hex|non-zero/);
    }

    // Basechain wc=0 enforcement on both V1 sunset and V2 active pools.
    const masterRaw = `-1:${'55'.repeat(32)}`;
    const masterFriendly = addrMaster.toString({ bounceable: true, urlSafe: true });
    for (const master of [masterRaw, masterFriendly]) {
      expect(() =>
        verifyRegistryMarket(makeMarket({ activePoolAddr: master }) as any)
      ).toThrow(/Basechain|wc=0/);
      expect(() =>
        verifyRegistryMarket(makeMarket({ sunsetPoolAddr: master }) as any)
      ).toThrow(/Basechain|wc=0/);
    }
    expect(() => assertBasechainPoolAddress('', 'V2 activePoolAddr')).toThrow(/Basechain|wc=0/);
    expect(() => assertBasechainPoolAddress('not-an-address', 'V2 activePoolAddr')).toThrow(
      /Basechain|wc=0/
    );

    // Version + distinctness invariants.
    expect(() => verifyRegistryMarket(makeMarket({ activeVersion: 1 }) as any)).toThrow(
      /activeVersion/
    );
    expect(() => verifyRegistryMarket(makeMarket({ sunsetVersion: 0 }) as any)).toThrow(
      /sunsetVersion/
    );
    expect(() =>
      verifyRegistryMarket(
        makeMarket({ sunsetPoolAddr: addrV2Pool.toRawString() }) as any
      )
    ).toThrow(/distinct/);
    expect(() => verifyRegistryMarket(makeMarket({ migrationDeadline: -1 }) as any)).toThrow(
      /migrationDeadline/
    );

    // Upgrade gating: any market with both sunset + active addresses shows the banner.
    expect(hasUpgradeAvailable(DEMO_REGISTRY)).toBe(false);
    expect(hasUpgradeAvailable(DEMO_REGISTRY_UPGRADE)).toBe(true);
    expect(hasUpgradeAvailable(null, true)).toBe(true);

    // Invalid codeHash in an otherwise upgrade-shaped registry is rejected per market.
    const invalidRegistry = {
      ...DEMO_REGISTRY_UPGRADE,
      markets: DEMO_REGISTRY_UPGRADE.markets.map((m, i) =>
        i === 0 ? { ...m, activeCodeHash: '0'.repeat(64) } : m
      ),
    };
    const views = collectUpgradeMarkets(invalidRegistry);
    expect(views).toHaveLength(3);
    expect(views[0].verified).toBeNull();
    expect(views[0].error).toMatch(/non-zero/);
    expect(views[1].verified).not.toBeNull();
    expect(collectUpgradeMarkets(DEMO_REGISTRY)).toEqual([]);

    // Deterministic deadline countdown helpers.
    const deadline = DEMO_MIGRATION_DEADLINE;
    const almost = (deadline - (2 * 86400 + 3 * 3600 + 5 * 60 + 7)) * 1000;
    expect(formatMigrationDeadlineRemaining(deadline, almost)).toBe('2d 3h 5m remaining');
    expect(formatMigrationDeadlineRemaining(deadline, (deadline + 3661) * 1000)).toBe(
      'Expired 1h 1m ago'
    );
    expect(formatMigrationDeadlineRemaining(0, Date.now())).toBe('No deadline set');
    expect(formatMigrationDeadlineUtc(deadline)).toMatch(/2028-08-16 .* UTC/);
    expect(formatMigrationDeadlineUtc(0)).toBe('—');
  });

  it('builds exact Step 1 exit BOCs from the V1 Sunset pool (WITHDRAW_COL / WITHDRAW_SUP / REPAY)', () => {
    const market = makeMarket() as any;
    const opId = 4242n;
    const shares = 250_000_000n;

    // OP_POS_WITHDRAW_COL (0xae100010)
    const col = buildMigrationStep1ExitTx({
      registryMarket: market,
      asset: 'col',
      opId,
      amount: shares,
      owner: addrOwner,
      recipient: addrOwner,
      v1UserPositionAddress: addrV1UserPos,
      minAssetsOut: 77n,
    });
    expect(col.step).toBe('exit');
    expect(col.asset).toBe('col');
    expect(col.targetPoolAddr).toBe(addrV1Pool.toRawString());
    expect(col.verified.v1PoolAddr).toBe(addrV1Pool.toRawString());
    expect(col.verified.v2CodeHash).toBe(V2_CODE_HASH);
    expect(col.tx.action).toBe('withdraw_col');
    expect(col.tx.opcode).toBe(TX_OPCODES.POS_WITHDRAW_COL);
    expect(col.tx.opcode).toBe(0xae100010);
    expect(col.tx.requiresPqSignature).toBe(true);
    expect(col.tx.userPositionAddress?.equals(addrV1UserPos)).toBe(true);
    expect(col.tx.poolAddress).toBeNull();
    expect(col.tx.payloadHashHex).toMatch(/^[0-9a-f]{64}$/);
    const colSlice = parseBoc(col.tx.bocHex).beginParse();
    expect(colSlice.loadUint(32)).toBe(0xae100010);
    expect(colSlice.loadUintBig(64)).toBe(opId);
    expect(colSlice.loadUintBig(128)).toBe(shares);
    expect(colSlice.loadAddress().equals(addrOwner)).toBe(true);
    expect(colSlice.loadUintBig(128)).toBe(77n);

    // Deterministic BOC across repeated builds.
    const colAgain = buildMigrationStep1ExitTx({
      registryMarket: market,
      asset: 'col',
      opId,
      amount: shares,
      owner: addrOwner,
      recipient: addrOwner,
      v1UserPositionAddress: addrV1UserPos,
      minAssetsOut: 77n,
    });
    expect(colAgain.tx.bocHex).toBe(col.tx.bocHex);

    // Placeholder V1 UserPosition derivation is allowed ONLY in explicit Demo Mode.
    const defaulted = buildMigrationStep1ExitTx({
      registryMarket: market,
      asset: 'col',
      opId,
      amount: 1n,
      owner: addrOwner,
      demoMode: true,
    });
    expect(defaulted.tx.userPositionAddress?.workChain).toBe(0);
    expect(defaulted.tx.userPositionAddress?.toRawString()).toBe(
      derivePlaceholderUserPosition(addrV1Pool.toRawString(), 0xb1)
    );
    expect(defaulted.destinationAddr).toBe(defaulted.tx.userPositionAddress?.toRawString());
    expect(derivePlaceholderUserPosition(addrV1Pool.toRawString(), 0xb1)).not.toBe(
      derivePlaceholderUserPosition(addrV2Pool.toRawString(), 0xb2)
    );

    // OP_POS_WITHDRAW_SUP (0xae100011)
    const sup = buildMigrationStep1ExitTx({
      registryMarket: market,
      asset: 'sup',
      opId: 55n,
      amount: 400_000n,
      owner: addrOwner,
      v1UserPositionAddress: addrV1UserPos,
    });
    expect(sup.step).toBe('exit');
    expect(sup.tx.action).toBe('withdraw_sup');
    expect(sup.tx.opcode).toBe(TX_OPCODES.POS_WITHDRAW_SUP);
    expect(sup.tx.opcode).toBe(0xae100011);
    const supSlice = parseBoc(sup.tx.bocHex).beginParse();
    expect(supSlice.loadUint(32)).toBe(0xae100011);
    expect(supSlice.loadUintBig(64)).toBe(55n);
    expect(supSlice.loadUintBig(128)).toBe(400_000n);

    // SUBOP_REPAY (0x03) via TEP-74 jetton transfer targeting the V1 sunset pool.
    const repay = buildMigrationStep1ExitTx({
      registryMarket: market,
      asset: 'repay',
      opId: 77n,
      amount: 1_234_567n,
      owner: addrOwner,
      recipient: addrOwner,
    });
    expect(repay.step).toBe('exit');
    expect(repay.tx.action).toBe('repay');
    expect(repay.tx.opcode).toBe(TX_OPCODES.JETTON_TRANSFER);
    expect(repay.tx.subOp).toBe(0x03);
    expect(repay.tx.requiresPqSignature).toBe(false);
    expect(repay.tx.poolAddress?.equals(addrV1Pool)).toBe(true);
    const repaySlice = parseBoc(repay.tx.bocHex).beginParse();
    expect(repaySlice.loadUint(32)).toBe(TX_OPCODES.JETTON_TRANSFER);
    expect(repaySlice.loadUintBig(64)).toBe(77n);
    expect(repaySlice.loadCoins()).toBe(1_234_567n);
    expect(repaySlice.loadAddress().equals(addrV1Pool)).toBe(true);
    expect(repaySlice.loadAddress().equals(addrOwner)).toBe(true);
    expect(repaySlice.loadBit()).toBe(false);
    expect(repaySlice.loadCoins()).toBe(TX_GAS.JETTON_FORWARD_TON);
    expect(repaySlice.loadBit()).toBe(true);
    const repayFwd = repaySlice.loadRef().beginParse();
    expect(repayFwd.loadUint(8)).toBe(0x03);
    expect(repayFwd.loadUintBig(64)).toBe(77n);
    expect(repayFwd.loadAddress().equals(addrOwner)).toBe(true);

    // Range + verification guards.
    expect(() =>
      buildMigrationStep1ExitTx({
        registryMarket: market,
        asset: 'col',
        opId,
        amount: 0n,
        owner: addrOwner,
      })
    ).toThrow(/positive bigint/);
    expect(() =>
      buildMigrationStep1ExitTx({
        registryMarket: makeMarket({ activeCodeHash: '0'.repeat(64) }) as any,
        asset: 'col',
        opId,
        amount: 1n,
        owner: addrOwner,
      })
    ).toThrow(/codeHash|non-zero/);
    expect(() =>
      buildMigrationStep1ExitTx({
        registryMarket: makeMarket({ sunsetPoolAddr: `-1:${'55'.repeat(32)}` }) as any,
        asset: 'repay',
        opId,
        amount: 1n,
        owner: addrOwner,
      })
    ).toThrow(/Basechain|wc=0/);
  });

  it('AUD2-L1 refuses placeholder V1 UserPosition in live mode and displays destination separately', () => {
    const market = makeMarket() as any;
    // Live/non-demo mode without explicit address must refuse for col + sup.
    for (const asset of ['col', 'sup'] as const) {
      expect(() =>
        buildMigrationStep1ExitTx({
          registryMarket: market,
          asset,
          opId: 1n,
          amount: 10n,
          owner: addrOwner,
          liveMode: true,
        })
      ).toThrow(/V1 UserPosition address.*live mode/);
      expect(() =>
        buildMigrationStep1ExitTx({
          registryMarket: market,
          asset,
          opId: 1n,
          amount: 10n,
          owner: addrOwner,
          demoMode: false,
        })
      ).toThrow(/V1 UserPosition address.*live mode/);
      // Default (unspecified) is treated as live, not demo.
      expect(() =>
        buildMigrationStep1ExitTx({
          registryMarket: market,
          asset,
          opId: 1n,
          amount: 10n,
          owner: addrOwner,
        })
      ).toThrow(/explicit Demo Mode/);
      // Even allowPlaceholderUserPosition cannot override live mode.
      expect(() =>
        buildMigrationStep1ExitTx({
          registryMarket: market,
          asset,
          opId: 1n,
          amount: 10n,
          owner: addrOwner,
          liveMode: true,
          demoMode: true,
          allowPlaceholderUserPosition: true,
        })
      ).toThrow(/live mode/);
    }
    // Explicit V1 UserPosition address works in live mode and is reported as
    // the message destination separately from the V1 pool.
    const live = buildMigrationStep1ExitTx({
      registryMarket: market,
      asset: 'col',
      opId: 2n,
      amount: 10n,
      owner: addrOwner,
      liveMode: true,
      v1UserPositionAddress: addrV1UserPos,
    });
    expect(live.targetPoolAddr).toBe(addrV1Pool.toRawString());
    expect(live.destinationAddr).toBe(addrV1UserPos.toRawString());
    expect(live.destinationAddr).not.toBe(live.targetPoolAddr);
    // Repay is unaffected (TEP-74 targets the V1 pool directly).
    const repay = buildMigrationStep1ExitTx({
      registryMarket: market,
      asset: 'repay',
      opId: 3n,
      amount: 10n,
      owner: addrOwner,
      liveMode: true,
    });
    expect(repay.destinationAddr).toBe(addrV1Pool.toRawString());

    const panelSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/migrationPanel.ts'),
      'utf8'
    );
    expect(panelSrc).toContain("addKeyValue(box, 'Target pool (wc=0)', result.targetPoolAddr, true)");
    expect(panelSrc).toContain(
      "addKeyValue(box, 'Message destination (wc=0)', result.destinationAddr, true)"
    );
    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(mainSrc).toContain('resolveV1UserPositionAddress');
    expect(mainSrc).toContain('p.positionAddress');
    expect(mainSrc).toContain("liveMode: state.mode !== 'demo'");
  });

  it('builds exact Step 2 deposit BOCs into the verified V2 Active pool (SUPPLY / DEPOSIT_COL)', () => {
    const market = makeMarket() as any;
    const opId = 99n;
    const amount = 5_000_000n;

    // SUBOP_DEPOSIT_COL (0x02)
    const depositCol = buildMigrationStep2DepositTx({
      registryMarket: market,
      asset: 'col',
      opId,
      amount,
      owner: addrOwner,
      recipient: addrOwner,
    });
    expect(depositCol.step).toBe('deposit');
    expect(depositCol.asset).toBe('col');
    expect(depositCol.targetPoolAddr).toBe(addrV2Pool.toRawString());
    expect(depositCol.verified.v2PoolAddr).toBe(addrV2Pool.toRawString());
    expect(depositCol.verified.v2CodeHash).toBe(V2_CODE_HASH);
    expect(depositCol.tx.action).toBe('deposit_col');
    expect(depositCol.tx.opcode).toBe(TX_OPCODES.JETTON_TRANSFER);
    expect(depositCol.tx.subOp).toBe(0x02);
    expect(depositCol.tx.poolAddress?.equals(addrV2Pool)).toBe(true);
    const dcSlice = parseBoc(depositCol.tx.bocHex).beginParse();
    expect(dcSlice.loadUint(32)).toBe(TX_OPCODES.JETTON_TRANSFER);
    expect(dcSlice.loadUintBig(64)).toBe(opId);
    expect(dcSlice.loadCoins()).toBe(amount);
    expect(dcSlice.loadAddress().equals(addrV2Pool)).toBe(true);
    expect(dcSlice.loadAddress().equals(addrOwner)).toBe(true);
    expect(dcSlice.loadBit()).toBe(false);
    expect(dcSlice.loadCoins()).toBe(TX_GAS.JETTON_FORWARD_TON);
    expect(dcSlice.loadBit()).toBe(true);
    const dcFwd = dcSlice.loadRef().beginParse();
    expect(dcFwd.loadUint(8)).toBe(0x02);
    expect(dcFwd.loadUintBig(64)).toBe(opId);
    expect(dcFwd.loadAddress().equals(addrOwner)).toBe(true);

    // SUBOP_SUPPLY (0x01)
    const supply = buildMigrationStep2DepositTx({
      registryMarket: market,
      asset: 'sup',
      opId: 101n,
      amount: 2_500_000n,
      owner: addrOwner,
      recipient: addrOwner,
    });
    expect(supply.step).toBe('deposit');
    expect(supply.tx.action).toBe('supply');
    expect(supply.tx.subOp).toBe(0x01);
    expect(supply.tx.poolAddress?.equals(addrV2Pool)).toBe(true);
    const supSlice = parseBoc(supply.tx.bocHex).beginParse();
    expect(supSlice.loadUint(32)).toBe(TX_OPCODES.JETTON_TRANSFER);
    expect(supSlice.loadUintBig(64)).toBe(101n);
    expect(supSlice.loadCoins()).toBe(2_500_000n);
    expect(supSlice.loadAddress().equals(addrV2Pool)).toBe(true);
    const supFwd = supSlice.loadRef().beginParse();
    expect(supFwd.loadUint(8)).toBe(0x01);

    // Friendly V2 pool address is canonicalized before binding into the BOC.
    const friendlyV2 = addrV2Pool.toString({ bounceable: false, urlSafe: true });
    const friendlyDeposit = buildMigrationStep2DepositTx({
      registryMarket: makeMarket({ activePoolAddr: friendlyV2 }) as any,
      asset: 'sup',
      opId: 1n,
      amount: 10n,
      owner: addrOwner,
    });
    expect(friendlyDeposit.targetPoolAddr).toBe(addrV2Pool.toRawString());
    expect(friendlyDeposit.tx.poolAddress?.equals(addrV2Pool)).toBe(true);

    // Zero / malformed codeHash, masterchain V2 pool, and zero amounts are refused.
    expect(() =>
      buildMigrationStep2DepositTx({
        registryMarket: makeMarket({ activeCodeHash: '0'.repeat(64) }) as any,
        asset: 'sup',
        opId: 1n,
        amount: 10n,
        owner: addrOwner,
      })
    ).toThrow(/codeHash|non-zero/);
    expect(() =>
      buildMigrationStep2DepositTx({
        registryMarket: makeMarket({ activePoolAddr: `-1:${'55'.repeat(32)}` }) as any,
        asset: 'sup',
        opId: 1n,
        amount: 10n,
        owner: addrOwner,
      })
    ).toThrow(/Basechain|wc=0/);
    expect(() =>
      buildMigrationStep2DepositTx({
        registryMarket: market,
        asset: 'sup',
        opId: 1n,
        amount: 0n,
        owner: addrOwner,
      })
    ).toThrow(/positive bigint/);
  });
});

// ============================================================
// TMA Test Web App — Extended static XSS / CSP / seed scan (migrationPanel + all TMA sources)
// ============================================================

describe('TMA Extended XSS / CSP / Seed Guard (migrationPanel + all TMA sources)', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');

  function walkFiles(dir: string): string[] {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walkFiles(full));
      else if (entry.isFile()) out.push(full);
    }
    return out.sort();
  }

  const allFiles = walkFiles(tmaRoot);
  const textFiles = allFiles.filter((file) => !/\.(wasm|woff2)$/i.test(file));
  const relativeFiles = textFiles.map((file) => path.relative(tmaRoot, file).replace(/\\/g, '/'));

  it('scans migrationPanel.ts and every TMA source file for dangerous sinks and inline handlers', () => {
    expect(relativeFiles).toContain('src/migrationPanel.ts');
    expect(relativeFiles).toContain('src/apiClient.ts');
    expect(relativeFiles).toContain('src/main.ts');
    expect(relativeFiles).toContain('src/walletAdapter.ts');
    expect(relativeFiles).toContain('src/txBuilder.ts');
    expect(relativeFiles).toContain('src/kytClient.ts');
    expect(textFiles.length).toBeGreaterThanOrEqual(15);

    const bannedPatterns = [
      /innerHTML/i,
      /outerHTML/i,
      /insertAdjacentHTML/i,
      /document\.write/i,
      /eval\s*\(/,
      /new\s+Function/i,
      /setAttribute\s*\(\s*['"]style['"]/i,
      /\.style\s*\./,
      /\.(onclick|onload|onerror|onmouseover|onsubmit)\s*=/i,
    ];
    for (const file of textFiles) {
      const text = fs.readFileSync(file, 'utf8');
      for (const pattern of bannedPatterns) {
        expect({
          file: path.relative(tmaRoot, file),
          pattern: String(pattern),
          hit: pattern.test(text),
        }).toEqual({
          file: path.relative(tmaRoot, file),
          pattern: String(pattern),
          hit: false,
        });
      }
    }

    // migrationPanel.ts must build DOM exclusively through createElement + textContent.
    const migrationPanel = fs.readFileSync(
      path.join(tmaRoot, 'src/migrationPanel.ts'),
      'utf8'
    );
    expect(migrationPanel).toContain('document.createElement');
    expect(migrationPanel).toContain('document.createTextNode');
    expect(migrationPanel).toContain('textContent');
    expect(migrationPanel).toContain('addEventListener');
    expect(migrationPanel).not.toMatch(/document\.createElement\s*\(\s*['"]script/i);
  });

  it('preserves strict CSP in index.html with zero inline scripts/on* attributes or wildcards', () => {
    const htmlFiles = allFiles.filter((file) => file.endsWith('.html'));
    expect(htmlFiles).toContain(path.join(tmaRoot, 'index.html'));
    for (const file of htmlFiles) {
      const html = fs.readFileSync(file, 'utf8');
      expect(html).not.toMatch(/<script\b(?![^>]*\bsrc=)[^>]*>/i);
      expect(html).not.toMatch(/\son[a-z][a-z0-9_-]*\s*=/i);
    }
    const html = fs.readFileSync(path.join(tmaRoot, 'index.html'), 'utf8');
    expect(html).toContain("default-src 'self'");
    expect(html).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(html).toContain("style-src 'self'");
    expect(html).toContain("object-src 'none'");
    expect(html).not.toContain("'unsafe-inline'");
    expect(html).not.toContain("'unsafe-eval'");
    expect(html).not.toMatch(/connect-src[^;]*\s\*\s*(;|$)/);
  });

  it('keeps migration/registry modules free of plaintext seed persistence', () => {
    for (const relative of ['src/apiClient.ts', 'src/migrationPanel.ts']) {
      const text = fs.readFileSync(path.join(tmaRoot, relative), 'utf8');
      expect(text).not.toContain('localStorage');
      expect(text).not.toContain('sessionStorage');
      expect(text).not.toContain('indexedDB');
      expect(text).not.toContain('masterSeedHex');
      expect(text).not.toContain('.setItem(');
    }
  });
});

// ============================================================
// Deployment proxy / Docker env / CI supply-chain parity (AUD2-H2/M2/L10)
// ============================================================

describe('Deployment proxy, env and CI parity (AUD2-H2/M2/I1/L10)', () => {
  const repoRoot = path.resolve(__dirname, '../..');
  const caddyPath = path.resolve(__dirname, '../deploy/caddy-pq-tls.Caddyfile');
  const nginxPath = path.resolve(__dirname, '../deploy/nginx-pq-tls.conf');

  it('AUD2-H2/M4/I1 proxies route /api/v1/*, nginx overwrites X-Forwarded-For and X-PQ-KEM is documented as capability advertisement', () => {
    const caddy = fs.readFileSync(caddyPath, 'utf8');
    const nginx = fs.readFileSync(nginxPath, 'utf8');
    const serverRs = fs.readFileSync(
      path.join(repoRoot, 'services-rs/crates/aegis-indexer/src/server.rs'),
      'utf8'
    );

    // Caddy routes the production Rust indexer API (/api/v1/*) plus /health and /livez;
    // /metrics is explicitly blocked from the public listener.
    expect(caddy).toMatch(/@api\s+path[^\n]*\/api\/v1\/\*/);
    expect(caddy).not.toMatch(/@api\s+path[^\n]*\/metrics/);
    expect(caddy).toMatch(/reverse_proxy\s+\{\$AEGIS_INDEXER_UPSTREAM:/);
    expect(nginx).toContain('location /api/v1/');
    expect(nginx).toContain('location = /metrics');
    expect(nginx).toContain('location ~ ^/(health|markets|alerts)$');
    expect(nginx).toContain('location /positions/');

    // Parity with the Rust axum route table.
    const routes = Array.from(serverRs.matchAll(/\.route\("([^"]+)"/g)).map((m) => m[1]);
    expect(routes).toContain('/api/v1/registry');
    expect(routes).toContain('/api/v1/markets');
    expect(routes).toContain('/api/v1/positions/:owner');
    for (const route of routes) {
      if (route.startsWith('/api/v1/')) {
        expect(caddy).toContain('/api/v1/*');
        expect(nginx).toContain('location /api/v1/');
      } else if (route === '/health' || route === '/markets' || route === '/alerts') {
        expect(caddy).toContain(route);
        expect(nginx).toContain('location ~ ^/(health|markets|alerts)$');
        expect(nginx).toContain(route.slice(1));
      } else {
        expect(caddy).toContain(route);
        expect(nginx).toContain(`location = ${route}`);
      }
    }

    // AUD2-M4: nginx must overwrite XFF (never append attacker-controlled hops).
    expect(nginx).toContain('proxy_set_header X-Forwarded-For $remote_addr;');
    expect(nginx).toContain('proxy_set_header X-Real-IP $remote_addr;');
    expect(nginx).not.toContain('$proxy_add_x_forwarded_for');
    expect(caddy).not.toContain('$proxy_add_x_forwarded_for');

    // AUD2-I1: header present but clearly annotated as capability advertisement.
    for (const cfg of [caddy, nginx]) {
      expect(cfg).toContain('X-PQ-KEM');
      expect(cfg).toMatch(/capability advertisement/i);
      expect(cfg).toContain('classical X25519 fallback');
    }
  });

  it('blocks public /metrics and omits localhost allowances from production /app.html CSP in Caddy and Nginx', () => {
    const caddy = fs.readFileSync(caddyPath, 'utf8');
    const nginx = fs.readFileSync(nginxPath, 'utf8');

    // Caddy: /metrics is not in the public @api matcher and both the exact
    // path and subtree are explicitly rejected with 403.
    const apiMatcher = caddy.split('\n').find((line) => /@api\s+path/.test(line)) ?? '';
    expect(apiMatcher).toContain('/api/v1/*');
    expect(apiMatcher).not.toMatch(/\/metrics(?:\s|$|\/\*)/);
    expect(caddy).toMatch(/handle \/metrics \{\s*respond "Forbidden" 403\s*\}/);
    expect(caddy).toMatch(/handle \/metrics\/\* \{\s*respond "Forbidden" 403\s*\}/);
    // Prometheus scraping is local-only (127.0.0.1:8080/metrics).
    expect(caddy).toContain('127.0.0.1:8080/metrics');

    // Nginx: exact + subtree /metrics return 403 and never proxy upstream.
    expect(nginx).toMatch(/location = \/metrics \{\s*return 403;\s*\}/);
    expect(nginx).toMatch(/location \^~ \/metrics\/ \{\s*return 403;\s*\}/);
    expect(nginx).not.toMatch(/location[^{]*\/metrics[^{]*\{[^}]*proxy_pass/);

    // Production /app.html CSP allowlist (Caddy + Nginx) must not include
    // loopback/localhost origins, while keeping the required https/wss + API/
    // SDK origins, and must not add quoted unsafe-inline.
    const productionAllowlist =
      "connect-src 'self' https: wss: https://tonapi.io https://api.ston.fi https://coins.llama.fi;";
    for (const cfg of [caddy, nginx]) {
      expect(cfg).toContain(productionAllowlist);
      expect(cfg).not.toContain("'unsafe-inline'");
      const cspLines = cfg
        .split('\n')
        .filter((line) => line.includes('Content-Security-Policy') && line.includes('connect-src'));
      expect(cspLines.length).toBeGreaterThanOrEqual(2);
      for (const line of cspLines) {
        expect(line).not.toContain('localhost');
        expect(line).not.toContain('127.0.0.1');
      }
      const appHtmlLine = cfg
        .split('\n')
        .find((line) => line.includes('Content-Security-Policy') && line.includes('https://tonapi.io'));
      expect(appHtmlLine).toBeDefined();
      expect(appHtmlLine!).toContain(productionAllowlist);
      expect(appHtmlLine!).not.toContain('localhost');
      expect(appHtmlLine!).not.toContain('127.0.0.1');
    }

    // Source HTML meta CSPs must also ship zero loopback origins.
    for (const name of ['index.html', 'app.html']) {
      const html = fs.readFileSync(path.resolve(__dirname, '../src/tma', name), 'utf8');
      const meta = html.match(
        /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/
      );
      expect(meta).not.toBeNull();
      expect(meta![1]).not.toContain('localhost');
      expect(meta![1]).not.toContain('127.0.0.1');
    }
    const viteConfig = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/vite.config.ts'),
      'utf8'
    );
    expect(viteConfig).toContain("apply: 'serve'");
    expect(viteConfig).toContain('transformIndexHtml');
  });

  it('AUD2-M2 compose anchors and .env.example whitelist every parsed Rust env key with safe defaults', () => {
    const compose = fs.readFileSync(path.join(repoRoot, 'infra/docker-compose.yml'), 'utf8');
    const example = fs.readFileSync(path.join(repoRoot, 'infra/.env.example'), 'utf8');
    const marker = (start: string, end: string): string => {
      const a = compose.indexOf(start);
      const b = compose.indexOf(end, a + start.length);
      expect(a).toBeGreaterThanOrEqual(0);
      expect(b).toBeGreaterThan(a);
      return compose.slice(a, b);
    };
    const alertBlock = marker('x-alert-env:', 'x-oracle-env:');
    const oracleBlock = marker('x-oracle-env:', 'x-liquidator-env:');
    const liquidatorBlock = marker('x-liquidator-env:', 'x-indexer-env:');
    const indexerBlock = marker('x-indexer-env:', 'x-sentinel-env:');
    const sentinelBlock = marker('x-sentinel-env:', 'services:');

    const alertKeys = [
      'ALERT_COOLDOWN_SEC',
      'ALERT_TIMEOUT_MS',
      'TELEGRAM_BOT_TOKEN',
      'TELEGRAM_CHAT_ID',
      'TELEGRAM_API_BASE_URL',
      'ALERT_WEBHOOK_URL',
      'ALERT_WEBHOOK_BEARER_TOKEN',
    ];
    const oracleKeys = [
      'CHECKPOINT_PATH',
      'HEALTHCHECK_PATH',
      'POLL_INTERVAL_MS',
      'MAX_CONSECUTIVE_ERRORS',
      'ORACLE_POLL_INTERVAL_MS',
      'MAX_SOURCE_AGE_SEC',
      'SOURCE_FUTURE_SKEW_SEC',
      'SOURCE_TIMEOUT_MS',
      'MIN_SOURCES',
      'ORACLE_START_EPOCH_ID',
      'PYTH_HERMES_API_KEY',
      'PYTH_TON_PRICE_ID',
      'PYTH_USDT_PRICE_ID',
      'STONFI_TON_ASSET',
      'STONFI_USDT_ASSET',
      'STONFI_TSTON_ASSET',
      'DEDUST_TON_USDT_POOL',
      'DEDUST_TSTON_TON_POOL',
      'ORACLE_KEYSTORE_PATH',
      'ORACLE_KEYSTORE_SLOT',
      'ORACLE_KEYSTORE_PASSPHRASE_FILE',
      'ORACLE_SIGNER_ID',
      'ORACLE_EPOCH_ADDRESS',
      'PROTOCOL_REGISTRY_ADDRESS',
      'ORACLE_NETWORK_ID',
      'ORACLE_VALID_UNTIL_SEC',
      'AEGIS_PASSPHRASE',
      'RPC_ENDPOINT',
      'RPC_API_KEY',
      'ORACLE_SIGNER_HOOK_PATH',
      'ORACLE_SIGNER_HOOK_TIMEOUT_MS',
      'ORACLE_FORWARD_TON_AMOUNT_TON',
      'ORACLE_BUNDLE_OUT_PATH',
      'ORACLE_QUORUM_SIGNERS_JSON',
      'ORACLE_COSIGNER_SIGNATURES_DIR',
      'ORACLE_MIN_QUORUM_SIGNATURES',
      'ORACLE_CHECKPOINT_PATH',
      'ORACLE_INLINE_POOLS',
      'ORACLE_REGISTERED_POOL_SCAN_LIMIT',
      'PYTH_HERMES_URL',
      'BINANCE_BASE_URL',
      'BINANCE_TON_SYMBOL',
      'BINANCE_USDT_SYMBOL',
      'OKX_BASE_URL',
      'OKX_TON_INST_ID',
      'OKX_USDT_INST_ID',
      'KRAKEN_BASE_URL',
      'KRAKEN_USDT_PAIR',
      'COINBASE_BASE_URL',
      'COINBASE_USDT_PRODUCT_ID',
      'STONFI_BASE_URL',
      'DEDUST_BASE_URL',
      'TONSTAKERS_BASE_URL',
    ];
    const liquidatorKeys = [
      'CHECKPOINT_PATH',
      'HEALTHCHECK_PATH',
      'POLL_INTERVAL_MS',
      'MAX_CONSECUTIVE_ERRORS',
      'LIQUIDATOR_POLL_INTERVAL_MS',
      'POLICY_COOLDOWN_SEC',
      'POLICY_MIN_MARGIN_USD',
      'POLICY_MAX_GLOBAL_TX_PER_MINUTE',
      'POLICY_IN_FLIGHT_TTL_SEC',
      'POLICY_LAST_ATTEMPT_TTL_SEC',
      'POLICY_MAX_ENTRIES',
      'MAX_ORACLE_AGE_SEC',
      'POLICY_MAX_RELATIVE_SPREAD',
      'POLICY_GAS_COST_USD',
      'MIN_GAS_RESERVE_TON',
      'LIQUIDATOR_DRY_RUN',
      'LIQUIDATOR_FORWARD_TON_AMOUNT_TON',
      'DISCOVERY_PAGE_SIZE',
      'MAX_TRACKED_POSITIONS',
      'DISCOVERY_MAX_PAGES_PER_POLL',
      'RPC_ENDPOINT',
      'RPC_API_KEY',
      'POOL_ADDRESS',
      'POOL_ADDRESS_MARKET_0',
      'POOL_ADDRESS_MARKET_1',
      'POOL_ADDRESS_MARKET_2',
      'PROTOCOL_REGISTRY_ADDRESS',
      'LIQUIDATOR_WATCHLIST_PATH',
      'ORACLE_BUNDLE_PATH',
      'ORACLE_CHECKPOINT_PATH',
      'LIQUIDATOR_WALLET_ADDRESS',
      'LIQUIDATOR_SENDER_ADDRESS',
      'LIQUIDATOR_JETTON_WALLET_ADDRESS',
      'LIQUIDATOR_JETTON_WALLET_MARKET_0',
      'LIQUIDATOR_JETTON_WALLET_MARKET_1',
      'LIQUIDATOR_JETTON_WALLET_MARKET_2',
      'LIQUIDATOR_SIGNER_HOOK_PATH',
      'LIQUIDATOR_SIGNER_HOOK',
      'LIQUIDATOR_SIGNER_HOOK_TIMEOUT_MS',
    ];
    const indexerKeys = [
      'CHECKPOINT_PATH',
      'HEALTHCHECK_PATH',
      'POLL_INTERVAL_MS',
      'MAX_CONSECUTIVE_ERRORS',
      'HOST',
      'PORT',
      'CORS_ORIGINS',
      'CORS_ORIGIN',
      'CORS_ALLOW_CREDENTIALS',
      'INDEXER_POLL_INTERVAL_MS',
      'EPOCH_MAX_AGE_SEC',
      'MIN_GAS_RESERVE_TON',
      'RPC_ENDPOINT',
      'RPC_API_KEY',
      'POOL_ADDRESS_MARKET_0',
      'POOL_ADDRESS_MARKET_1',
      'POOL_ADDRESS_MARKET_2',
      'PROTOCOL_REGISTRY_ADDRESS',
      'RATE_LIMIT_PER_SEC',
      'RATE_LIMIT_BURST',
      'RATE_LIMIT_MAX_IPS',
      'TRUST_PROXY',
      'TRUST_CLOUDFLARE_HEADER',
      'TRUSTED_PROXY_HOPS',
      'MAX_URL_LENGTH',
      'ORACLE_EPOCH_ADDRESS',
      'ORACLE_ADDRESS',
      'GUARDIAN_TIMELOCK_ADDRESS',
      'GUARDIAN_ADDRESS',
      'LIQUIDATOR_ADDRESS',
      'LIQUIDATOR_WALLET_ADDRESS',
      'ORACLE_BUNDLE_PATH',
      'ORACLE_CHECKPOINT_PATH',
      'ORACLE_FEEDS_PATH',
      'INDEXER_DEMO_SEED',
      'WTON_MASTER_ADDRESS',
      'USDT_JETTON_MASTER',
      'USDT_JETTON_WALLET_CODE_BOC',
      'USDT_JETTON_LAYOUT',
      'TSTON_JETTON_MASTER',
      'TSTON_JETTON_WALLET_CODE_BOC',
      'TSTON_JETTON_LAYOUT',
      'TSTON_HAS_SILENT_BOUNCE_FLAG',
      'WTON_JETTON_WALLET_CODE_BOC',
      'WTON_JETTON_LAYOUT',
      'WTON_HAS_SILENT_BOUNCE_FLAG',
      'DISCOVERY_PAGE_SIZE',
      'MAX_TRACKED_POSITIONS',
      'DISCOVERY_MAX_PAGES_PER_POLL',
      'KYT_ENABLED',
      'KYT_PROVIDER',
      'KYT_API_KEY',
      'KYT_ENDPOINT_URL',
      'KYT_DENYLIST_PATH',
      'KYT_FAIL_MODE',
      'KYT_BLOCK_SEVERITY',
      'KYT_CACHE_TTL_SEC',
      'KYT_TIMEOUT_MS',
      'KYT_REQUIRE_NONEMPTY_DENYLIST',
    ];
    const sentinelKeys = [
      'CHECKPOINT_PATH',
      'SENTINEL_INCIDENT_DIR',
      'HEALTHCHECK_PATH',
      'POLL_INTERVAL_MS',
      'SENTINEL_POLL_INTERVAL_MS',
      'MAX_CONSECUTIVE_ERRORS',
      'MAX_ORACLE_AGE_SEC',
      'MAX_LST_DEPEG_BPS',
      'MAX_STABLE_DEPEG_BPS',
      'MAX_PRICE_JUMP_BPS',
      'MAX_S_TOTAL_DROP_BPS',
      'MAX_ESCROW_IN',
      'MAX_ESCROW_OUT',
      'MIN_WTON_RESERVE_TON',
      'TSTON_TON_ANCHOR',
      'USDT_USD_ANCHOR',
      'PROTOCOL_REGISTRY_ADDRESS',
      'GUARDIAN_TIMELOCK_ADDRESS',
      'GUARDIAN_ADDRESS',
      'WTON_MASTER_ADDRESS',
      'POOL_ADDRESS_MARKET_0',
      'POOL_ADDRESS_MARKET_1',
      'POOL_ADDRESS_MARKET_2',
      'POOL_ADDRESS',
      'RPC_ENDPOINT',
      'RPC_API_KEY',
      'SENTINEL_NETWORK_ID',
      'SENTINEL_PRICE_FEEDS_FILE',
      'ORACLE_BUNDLE_PATH',
      'ORACLE_CHECKPOINT_PATH',
      'SENTINEL_FEED_SNAPSHOTS_PATH',
      'SENTINEL_PRICE_MODE',
      'SENTINEL_GOV_PAGE_SIZE',
      'SENTINEL_GOV_MAX_PAGES_PER_POLL',
    ];

    const hasComposeKey = (block: string, key: string): boolean =>
      new RegExp(`^\\s+${key}:`, 'm').test(block);
    for (const key of alertKeys) {
      expect({ key, present: hasComposeKey(alertBlock, key) }).toEqual({ key, present: true });
    }
    const blocks: Array<[string, string, string[]]> = [
      ['oracle', oracleBlock, oracleKeys],
      ['liquidator', liquidatorBlock, liquidatorKeys],
      ['indexer', indexerBlock, indexerKeys],
      ['sentinel', sentinelBlock, sentinelKeys],
    ];
    for (const [name, block, keys] of blocks) {
      expect({ name, inheritedAlertEnv: block.includes('<<: *alert-env') }).toEqual({
        name,
        inheritedAlertEnv: true,
      });
      for (const key of keys) {
        expect({ service: name, key, present: hasComposeKey(block, key) }).toEqual({
          service: name,
          key,
          present: true,
        });
      }
    }
    const allKeys = new Set<string>([
      ...alertKeys,
      ...oracleKeys,
      ...liquidatorKeys,
      ...indexerKeys,
      ...sentinelKeys,
    ]);
    for (const key of allKeys) {
      expect({
        key,
        presentInEnvExample: new RegExp(`^${key}=`, 'm').test(example),
      }).toEqual({ key, presentInEnvExample: true });
    }

    // Safe defaults preserved; no real secrets in the template.
    expect(example).toMatch(/^MIN_SOURCES=3$/m);
    expect(example).toMatch(/^LIQUIDATOR_DRY_RUN=true$/m);
    expect(example).toMatch(/^LIQUIDATOR_FORWARD_TON_AMOUNT_TON=0\.25$/m);
    expect(example).toMatch(/^TSTON_TON_ANCHOR=auto$/m);
    expect(example).toMatch(/^INDEXER_DEMO_SEED=false$/m);
    expect(example).toMatch(/^ORACLE_MIN_QUORUM_SIGNATURES=2$/m);
    expect(example).toMatch(/^ORACLE_CHECKPOINT_PATH=\s*$/m);
    expect(example).toMatch(/^ORACLE_BUNDLE_OUT_PATH=\s*$/m);
    expect(example).toMatch(/^TRUST_PROXY=\s*$/m);
    expect(example).toMatch(/^TRUST_CLOUDFLARE_HEADER=false$/m);
    expect(example).toMatch(/^AEGIS_PASSPHRASE=\s*$/m);
    expect(example).toMatch(/^LIQUIDATOR_SIGNER_HOOK_PATH=\s*$/m);
    // KYT safe defaults: blank vendor key/endpoint/denylist path, fail-closed.
    expect(example).toMatch(/^KYT_ENABLED=true$/m);
    expect(example).toMatch(/^KYT_PROVIDER=local_denylist$/m);
    expect(example).toMatch(/^KYT_API_KEY=\s*$/m);
    expect(example).toMatch(/^KYT_ENDPOINT_URL=\s*$/m);
    expect(example).toMatch(/^KYT_DENYLIST_PATH=\s*$/m);
    expect(example).toMatch(/^KYT_FAIL_MODE=closed$/m);
    expect(example).toMatch(/^KYT_BLOCK_SEVERITY=severe$/m);
    expect(example).toMatch(/^KYT_CACHE_TTL_SEC=300$/m);
    expect(example).toMatch(/^KYT_TIMEOUT_MS=5000$/m);
    expect(example).toMatch(/^KYT_REQUIRE_NONEMPTY_DENYLIST=true$/m);
  });

  it('F-02/F-10 separates TRUST_CLOUDFLARE_HEADER from TRUST_PROXY and ships Kraken env defaults', () => {
    const compose = fs.readFileSync(path.join(repoRoot, 'infra/docker-compose.yml'), 'utf8');
    const example = fs.readFileSync(path.join(repoRoot, 'infra/.env.example'), 'utf8');
    const caddy = fs.readFileSync(caddyPath, 'utf8');
    const nginx = fs.readFileSync(nginxPath, 'utf8');

    // Docker Compose exposes the indexer only on the internal network behind
    // Caddy, so TRUST_PROXY defaults to true; Cloudflare header trust stays
    // opt-in (false) unless the origin is strictly firewalled to Cloudflare.
    expect(compose).toContain('TRUST_PROXY: "${TRUST_PROXY:-true}"');
    expect(compose).toContain('TRUST_CLOUDFLARE_HEADER: "${TRUST_CLOUDFLARE_HEADER:-false}"');
    expect(compose).toContain('KRAKEN_BASE_URL: "${KRAKEN_BASE_URL:-https://api.kraken.com}"');
    expect(compose).toContain('KRAKEN_USDT_PAIR: "${KRAKEN_USDT_PAIR:-USDTUSD}"');
    expect(compose).toContain('COINBASE_BASE_URL: "${COINBASE_BASE_URL:-https://api.exchange.coinbase.com}"');
    expect(compose).toContain('COINBASE_USDT_PRODUCT_ID: "${COINBASE_USDT_PRODUCT_ID:-USDT-USD}"');

    // Bare-metal .env.example leaves TRUST_PROXY blank (bare-metal defaults to
    // false and Compose resolves ${TRUST_PROXY:-true} to true behind Caddy),
    // and disables Cloudflare header trust unless explicitly enabled.
    expect(example).toMatch(/^TRUST_PROXY=\s*$/m);
    expect(example).toMatch(/^TRUST_CLOUDFLARE_HEADER=false$/m);
    expect(example).toMatch(/^KRAKEN_BASE_URL=https:\/\/api\.kraken\.com$/m);
    expect(example).toMatch(/^KRAKEN_USDT_PAIR=USDTUSD$/m);
    expect(example).toMatch(/^COINBASE_BASE_URL=https:\/\/api\.exchange\.coinbase\.com$/m);
    expect(example).toMatch(/^COINBASE_USDT_PRODUCT_ID=USDT-USD$/m);

    // Direct proxy deployments strip client-supplied CF-Connecting-IP so it
    // cannot be rotated to bypass per-IP rate limiting.
    expect(caddy).toContain('header_up -CF-Connecting-IP');
    const proxiedLocations = nginx
      .split(/\n\s*location\s+/)
      .slice(1)
      .filter((block) => block.includes('proxy_pass'));
    expect(proxiedLocations).toHaveLength(4);
    for (const block of proxiedLocations) {
      expect(block).toContain('proxy_set_header CF-Connecting-IP "";');
    }
  });

  it('R2-M4 resolves blank .env.example TRUST_PROXY through docker-compose :- defaults', () => {
    const compose = fs.readFileSync(path.join(repoRoot, 'infra/docker-compose.yml'), 'utf8');
    const example = fs.readFileSync(path.join(repoRoot, 'infra/.env.example'), 'utf8');
    const envVars: Record<string, string> = {};
    for (const line of example.split(/\r?\n/)) {
      const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
      if (m) envVars[m[1]] = m[2].trim();
    }
    // Parse the actual Compose `${VAR:-default}` expression for each key and
    // apply Docker Compose's interpolation rule: unset OR empty blank value
    // resolves to the default, non-empty value overrides it.
    const resolveCompose = (key: string): string => {
      const expr = new RegExp(`^\\s*${key}: "\\$\\{${key}:-([^}]*)\\}"$`, 'm').exec(compose);
      expect(expr).not.toBeNull();
      const fallback = expr![1];
      const raw = envVars[key];
      return raw === undefined || raw === '' ? fallback : raw;
    };
    expect(envVars.TRUST_PROXY).toBe('');
    expect(resolveCompose('TRUST_PROXY')).toBe('true');
    expect(resolveCompose('TRUST_CLOUDFLARE_HEADER')).toBe('false');

    // Explicit non-empty override in .env.example wins over the compose default.
    const overridden = { ...envVars, TRUST_PROXY: 'false' };
    const raw = overridden.TRUST_PROXY;
    expect(raw === '' || raw === undefined ? 'true' : raw).toBe('false');
  });

  it('AUD2-L10 CI + sync-wasm pin and verify the exact WASM SHA-256 parity', () => {
    const expected =
      '132d5577515e938cda754760e4097942833ef6a4c6ca2aeef3d6c1e958b08c0e';
    const wasmPath = path.resolve(__dirname, '../src/tma/public/aegis_pq_wasm.wasm');
    const wasm = fs.readFileSync(wasmPath);
    expect(wasm.length).toBe(104_605);
    expect(createHash('sha256').update(wasm).digest('hex')).toBe(expected);

    const syncScript = fs.readFileSync(
      path.resolve(__dirname, '../scripts/sync-wasm.mjs'),
      'utf8'
    );
    expect(syncScript).toContain(expected);
    expect(syncScript).toContain('createHash');
    expect(syncScript).toContain('EXPECTED_WASM_BYTES = 104_605');

    const ci = fs.readFileSync(
      path.join(repoRoot, '.github/workflows/ci.yml'),
      'utf8'
    );
    expect(ci).toContain(expected);
    expect(ci).toContain('wasm-rs/target/wasm32-unknown-unknown/release/aegis_pq_wasm.wasm');
    expect(ci).toContain('services/src/tma/public/aegis_pq_wasm.wasm');
    expect(ci).toContain('test "$built_hash" = "$checked_in_hash"');
    expect(ci).toContain('test "$checked_in_hash" = "$EXPECTED_SHA256"');
    // All third-party actions pinned to verified 40-hex commit SHAs.
    const uses = Array.from(ci.matchAll(/^\s*uses:\s*([^\s#]+)/gm)).map((m) => m[1]);
    expect(uses.length).toBeGreaterThan(8);
    for (const use of uses) {
      expect(use).toMatch(/^[^@]+@[0-9a-f]{40}$/);
    }
    expect(ci).toContain('1.99.0');
  });
});

// ============================================================
// TMA KYT screening gate (OFAC / sanctions / exploit)
// ============================================================

describe('TMA KYT Screening Gate (OFAC / sanctions / exploit)', () => {
  beforeEach(() => {
    installInProcessNavigatorLocks();
  });

  afterEach(() => {
    restoreTestNavigator();
  });

  const CLEAN = `0:${'11'.repeat(32)}`;
  const CLEAN_2 = `0:${'22'.repeat(32)}`;
  const CLEAN_3 = `0:${'33'.repeat(32)}`;
  const CLEAN_4 = `0:${'44'.repeat(32)}`;
  const SANCTIONED = DEMO_SANCTIONED_ADDRESS;
  const screenedAt = 1_766_260_500;

  function kytPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      address: CLEAN,
      allowed: true,
      riskLevel: 'low',
      categories: [],
      provider: 'local_denylist',
      screenedAt,
      cached: false,
      reason: 'No local KYT denylist match',
      ...overrides,
    };
  }

  function blockedPayload(address = SANCTIONED): Record<string, unknown> {
    return kytPayload({
      address,
      allowed: false,
      riskLevel: 'severe',
      categories: ['sanctions', 'exploit'],
      reason: 'Synthetic demo sanctioned address',
    });
  }

  function jsonFetchResponse(
    body: unknown,
    opts: { status?: number; rawText?: string } = {}
  ): { ok: boolean; status: number; text: () => Promise<string> } {
    const status = opts.status ?? 200;
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => (opts.rawText !== undefined ? opts.rawText : JSON.stringify(body)),
    };
  }

  it('strictly parses camelCase KytScreenResult and rejects invalid/contradictory schemas', () => {
    const parsed = parseKytScreenResponse(kytPayload());
    expect(parsed).toEqual({
      address: CLEAN,
      allowed: true,
      riskLevel: 'low',
      categories: [],
      provider: 'local_denylist',
      screenedAt,
      cached: false,
      reason: 'No local KYT denylist match',
    });
    const blocked = parseKytScreenResponse(blockedPayload());
    expect(blocked.allowed).toBe(false);
    expect(blocked.riskLevel).toBe('severe');
    expect(blocked.categories).toEqual(['sanctions', 'exploit']);
    // Friendly Basechain form is canonicalized to raw 0:<hex>.
    const friendly = parseKytScreenResponse(kytPayload({ address: DEMO_ADDRESS.friendly }));
    expect(friendly.address).toBe(DEMO_ADDRESS.raw);

    const badCases: unknown[] = [
      null,
      [],
      {},
      kytPayload({ address: `-1:${'11'.repeat(32)}` }),
      kytPayload({ address: 'not-an-address' }),
      kytPayload({ address: '0:1234' }),
      kytPayload({ address: `${CLEAN}\n` }),
      kytPayload({ allowed: 'true' }),
      kytPayload({ riskLevel: 'critical' }),
      kytPayload({ riskLevel: 7 }),
      kytPayload({ categories: 'sanctions' }),
      kytPayload({ categories: ['sanctions\n'] }),
      kytPayload({ categories: Array.from({ length: 33 }, () => 'x') }),
      kytPayload({ provider: '' }),
      kytPayload({ provider: 'bad provider!' }),
      kytPayload({ screenedAt: Number.NaN }),
      kytPayload({ screenedAt: 1.5 }),
      kytPayload({ screenedAt: -1 }),
      kytPayload({ cached: 'false' }),
      kytPayload({ reason: 123 }),
      kytPayload({ reason: 'bad\u0000reason' }),
      kytPayload({ allowed: true, riskLevel: 'severe' }),
      kytPayload({ allowed: true, riskLevel: 'low', categories: ['sanctions'] }),
      kytPayload({ allowed: true, riskLevel: 'low', categories: ['stolen_funds'] }),
    ];
    for (const bad of badCases) {
      let caught: unknown = null;
      try {
        parseKytScreenResponse(bad);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(KytClientError);
      expect((caught as KytClientError).code).toBe('invalid_schema');
    }
  });

  it('screens live addresses via GET /api/v1/kyt/screen/:address and fails closed on 503/network/invalid schema', async () => {
    const calls: string[] = [];
    const client = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async (url) => {
        calls.push(url);
        if (url.endsWith(encodeURIComponent(CLEAN))) return jsonFetchResponse(kytPayload());
        if (url.endsWith(encodeURIComponent(SANCTIONED))) {
          return jsonFetchResponse(blockedPayload());
        }
        if (url.endsWith(encodeURIComponent(CLEAN_2))) {
          return jsonFetchResponse({ error: 'provider_down' }, { status: 503 });
        }
        if (url.endsWith(encodeURIComponent(CLEAN_3))) {
          throw new Error('simulated network outage');
        }
        if (url.endsWith(encodeURIComponent(CLEAN_4))) {
          return jsonFetchResponse({ allowed: true, riskLevel: 'low' });
        }
        return jsonFetchResponse({ error: 'not_found' }, { status: 404 });
      },
    });

    const clear = await screenAddress(client, CLEAN, false);
    expect(clear.allowed).toBe(true);
    expect(clear.riskLevel).toBe('low');
    expect(clear.categories).toEqual([]);
    expect(clear.provider).toBe('local_denylist');
    expect(calls[0]).toBe(
      `https://indexer.example.com/api/v1/kyt/screen/${encodeURIComponent(CLEAN)}`
    );

    const blocked = await screenAddress(client, SANCTIONED, false);
    expect(blocked.allowed).toBe(false);
    expect(blocked.riskLevel).toBe('severe');
    expect(blocked.categories).toEqual(['sanctions', 'exploit']);
    expect(blocked.reason).toMatch(/Synthetic demo sanctioned/);

    // 503, network error and invalid schema all fail closed.
    for (const [addr, pattern] of [
      [CLEAN_2, /fail-closed|failed closed/i],
      [CLEAN_3, /fail-closed|failed closed/i],
      [CLEAN_4, /failed closed|fail-closed/i],
    ] as const) {
      const failed = await screenAddress(client, addr, false);
      expect(failed.allowed).toBe(false);
      expect(failed.riskLevel).toBe('unavailable');
      expect(failed.categories).toContain('provider_unavailable');
      expect(failed.provider).toBe('gateway');
      expect(failed.reason).toMatch(pattern);
    }

    // Invalid / masterchain addresses fail closed without throwing.
    for (const bad of [`-1:${'55'.repeat(32)}`, 'not-an-address']) {
      const failed = await screenAddress(client, bad, false);
      expect(failed.allowed).toBe(false);
      expect(failed.riskLevel).toBe('unavailable');
      expect(failed.reason).toMatch(/Invalid Basechain/i);
    }
  });

  it('deduplicates actors and blocks distinct sanctioned onBehalf/recipient addresses', async () => {
    const calls: string[] = [];
    const client = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async (url) => {
        calls.push(url);
        if (url.endsWith(encodeURIComponent(SANCTIONED))) {
          return jsonFetchResponse(blockedPayload());
        }
        return jsonFetchResponse(kytPayload({ address: CLEAN }));
      },
    });

    const screened = await screenTransactionActors(
      client,
      [CLEAN, CLEAN, SANCTIONED, CLEAN, null, undefined, ''],
      false
    );
    expect(calls).toHaveLength(2);
    expect(screened.results).toHaveLength(2);
    expect(screened.allowed).toBe(false);
    expect(screened.blockedAddress).toBe(SANCTIONED);
    expect(screened.reason).toContain(SANCTIONED);
    expect(screened.reason).toMatch(/sanctions|exploit|severe/i);
    // Wallet itself was cleared; only the distinct recipient was blocked.
    expect(screened.results[0].address).toBe(CLEAN);
    expect(screened.results[0].allowed).toBe(true);
    expect(screened.results[1].address).toBe(SANCTIONED);
    expect(screened.results[1].allowed).toBe(false);

    // All-clear actors pass.
    const allClearClient = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async (url, init) => {
        calls.push(url);
        const target = url.endsWith(encodeURIComponent(CLEAN_2)) ? CLEAN_2 : CLEAN;
        return jsonFetchResponse(kytPayload({ address: target }));
      },
    });
    const allowed = await screenTransactionActors(
      allClearClient,
      [CLEAN, CLEAN_2, CLEAN],
      false
    );
    expect(allowed.allowed).toBe(true);
    expect(allowed.results).toHaveLength(2);
    expect(allowed.blockedAddress).toBeNull();

    // No actors => fail closed.
    const empty = await screenTransactionActors(allClearClient, [], false);
    expect(empty.allowed).toBe(false);
    expect(empty.reason).toMatch(/No transaction actor/i);

    // Invalid recipient fails closed even if wallet is clear.
    const invalidRecipient = await screenTransactionActors(
      allClearClient,
      [CLEAN, 'not-an-address'],
      false
    );
    expect(invalidRecipient.allowed).toBe(false);
    expect(invalidRecipient.results).toHaveLength(2);
    expect(invalidRecipient.results[1].riskLevel).toBe('unavailable');
  });

  it('Demo Mode blocks the synthetic sanctioned address offline and clears ordinary demo addresses', async () => {
    const demoClient = createIndexerClient({ mode: 'demo' });
    expect(demoClient.baseUrl).toBeNull();

    const clear = await screenAddress(demoClient, DEMO_ADDRESS.raw, true);
    expect(clear.allowed).toBe(true);
    expect(clear.riskLevel).toBe('low');
    expect(clear.provider).toBe('demo');
    expect(clear.categories).toEqual([]);
    expect(clear.screenedAt).toBe(DEMO_SCREENED_AT);

    const sanctioned = await screenAddress(demoClient, SANCTIONED, true);
    expect(sanctioned.allowed).toBe(false);
    expect(sanctioned.riskLevel).toBe('severe');
    expect(sanctioned.categories).toEqual(['sanctions', 'exploit']);
    expect(sanctioned.provider).toBe('demo');
    expect(sanctioned.reason).toMatch(/Synthetic demo/);

    // Friendly form of the same synthetic hash is blocked in Demo Mode too.
    const friendlySanctioned = new Address(
      0,
      Buffer.from('deadbeef'.repeat(8), 'hex')
    ).toString({ bounceable: true, urlSafe: true });
    const sanctionedFriendly = await screenAddress(demoClient, friendlySanctioned, true);
    expect(sanctionedFriendly.address).toBe(SANCTIONED);
    expect(sanctionedFriendly.allowed).toBe(false);

    const actors = await screenTransactionActors(
      demoClient,
      [DEMO_ADDRESS.raw, SANCTIONED, DEMO_ADDRESS.raw],
      true
    );
    expect(actors.allowed).toBe(false);
    expect(actors.results).toHaveLength(2);
    expect(actors.blockedAddress).toBe(SANCTIONED);

    // Status labels + non-custodial disclaimer.
    expect(KYT_STATUS_LABELS.clear).toBe('KYT: Clear');
    expect(KYT_STATUS_LABELS.blocked).toBe('KYT: Blocked');
    expect(KYT_STATUS_LABELS.unavailable).toBe('KYT: Unavailable (Fail-Closed)');
    expect(KYT_DISCLAIMER).toMatch(/non-custodial/i);
    expect(KYT_DISCLAIMER).toMatch(/No vendor API keys/i);
    expect(getKytDisplayStatus(actors).label).toBe('KYT: Blocked');
    expect(getKytDisplayStatus(actors).kind).toBe('danger');
    const clearScreening = await screenTransactionActors(
      demoClient,
      [DEMO_ADDRESS.raw],
      true
    );
    expect(getKytDisplayStatus(clearScreening).label).toBe('KYT: Clear');
    expect(getKytDisplayStatus(clearScreening).kind).toBe('ok');
    const unavailable = await screenTransactionActors(
      demoClient,
      ['not-an-address'],
      true
    );
    expect(getKytDisplayStatus(unavailable).label).toBe(
      'KYT: Unavailable (Fail-Closed)'
    );
  });

  it('blocked/unavailable KYT refuses tx build & signing and leaves keystore next_leaf untouched (zero leaf burned)', async () => {
    const realWasm = await loadAegisWasm(REAL_WASM_PATH);
    const passphrase = 'kyt-gate-leaf-preservation-pass';
    const ks = await createAegisPqKeystore({
      masterSeed: u8(0x42),
      pkSeed: u8(0x24),
      height: 4,
      passphrase,
      wasm: realWasm,
    });
    const vault = new AegisPqKeystoreVault(
      new MemoryStorage(),
      AEGIS_KEYSTORE_STORAGE_KEY
    );
    vault.saveKeystore(ks);
    expect(ks.public.slots[0].next_leaf).toBe(0);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(0);
    const message = {
      workchain: 0,
      contractAddr: u8(0x44),
      networkId: -239,
      validUntil: 1_766_260_000,
      payloadHash: u8(0x55),
    };

    const blockedClient = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () => jsonFetchResponse(blockedPayload()),
    });
    const downClient = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () => jsonFetchResponse({ error: 'down' }, { status: 503 }),
    });

    let buildCalls = 0;
    let signCalls = 0;
    const refusedBuild = await runKytGatedAction(
      () => screenTransactionActors(blockedClient, [SANCTIONED], false),
      () => {
        buildCalls++;
        return buildTransaction({
          marketId: 0,
          action: 'borrow',
          opId: 1n,
          amount: 1_000_000n,
          owner: SANCTIONED,
          recipient: SANCTIONED,
          leafIdx: 0,
          validUntil: 1_766_260_000,
        });
      }
    );
    expect(refusedBuild.allowed).toBe(false);
    expect(refusedBuild.result).toBeUndefined();
    expect(buildCalls).toBe(0);

    const refusedSign = await runKytGatedAction(
      () => screenTransactionActors(blockedClient, [SANCTIONED], false),
      async () => {
        signCalls++;
        return signWithAegisPqKeystoreFromVault({
          vault,
          expectedKeystore: ks,
          passphrase,
          slot: 0,
          message,
          wasm: realWasm,
        });
      }
    );
    expect(refusedSign.allowed).toBe(false);
    expect(refusedSign.screening.blockedAddress).toBe(SANCTIONED);
    expect(signCalls).toBe(0);
    expect(ks.public.slots[0].next_leaf).toBe(0);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(0);

    // Fail-closed 503 also never reaches signing or burns a leaf.
    const refusedUnavailable = await runKytGatedAction(
      () => screenTransactionActors(downClient, [CLEAN], false),
      async () => {
        signCalls++;
        return signWithAegisPqKeystoreFromVault({
          vault,
          expectedKeystore: ks,
          passphrase,
          slot: 0,
          message,
          wasm: realWasm,
        });
      }
    );
    expect(refusedUnavailable.allowed).toBe(false);
    expect(refusedUnavailable.screening.results[0].riskLevel).toBe('unavailable');
    expect(signCalls).toBe(0);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(0);

    // Clear address: the same gate allows signing and consumes exactly leaf 0.
    const clearClient = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () => jsonFetchResponse(kytPayload({ address: CLEAN })),
    });
    const allowedSign = await runKytGatedAction(
      () => screenTransactionActors(clearClient, [CLEAN], false),
      async () => {
        signCalls++;
        return signWithAegisPqKeystoreFromVault({
          vault,
          expectedKeystore: ks,
          passphrase,
          slot: 0,
          message,
          wasm: realWasm,
        });
      }
    );
    expect(allowedSign.allowed).toBe(true);
    expect(allowedSign.result?.reservation.leafIdx).toBe(0);
    expect(signCalls).toBe(1);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(1);

    // Migration builders carry defense-in-depth KYT refusal.
    const market = {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: CLEAN_2,
      activeCodeHash: 'a'.repeat(64),
      sunsetVersion: 1,
      sunsetPoolAddr: CLEAN,
      migrationDeadline: 1_850_000_000,
    };
    for (const build of [buildMigrationStep1ExitTx, buildMigrationStep2DepositTx]) {
      let caught: unknown = null;
      try {
        build({
          registryMarket: market,
          asset: 'col',
          opId: 1n,
          amount: 10n,
          owner: CLEAN,
          recipient: CLEAN,
          v1UserPositionAddress: CLEAN_3,
          demoMode: true,
          kytAllowed: false,
          kytReason: 'sanctions hit',
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(MigrationPanelError);
      expect((caught as MigrationPanelError).code).toBe('kyt_blocked');
      expect((caught as Error).message).toMatch(/sanctions hit/);
    }
  }, 90000);

  it('main/migration wiring screens BEFORE signing/send/migration and keeps the TMA free of vendor keys/inline sinks', () => {
    const tmaRoot = path.resolve(__dirname, '../src/tma');
    const mainSrc = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    const migrationSrc = fs.readFileSync(
      path.join(tmaRoot, 'src/migrationPanel.ts'),
      'utf8'
    );
    const kytSrc = fs.readFileSync(path.join(tmaRoot, 'src/kytClient.ts'), 'utf8');

    // KYT badge + disclaimer + safe DOM wiring.
    expect(mainSrc).toContain('getKytDisplayStatus');
    expect(mainSrc).toContain('KYT_DISCLAIMER');
    expect(mainSrc).toContain('kyt-status-badge');
    expect(mainSrc).toContain('kyt-disclaimer');
    expect(migrationSrc).toContain('getKytDisplayStatus');
    expect(migrationSrc).toContain('KYT_DISCLAIMER');
    expect(migrationSrc).toContain('migration-kyt-status-badge');

    // Auto-screen on watch + TON Connect.
    expect(mainSrc).toContain('await refreshKytScreening();');

    // handleSignAndBuild: KYT gate MUST precede signWithAegisPqKeystoreFromVault.
    const signStart = mainSrc.indexOf('async function handleSignAndBuild');
    const sendStart = mainSrc.indexOf('async function handleTonConnectSend');
    expect(signStart).toBeGreaterThan(-1);
    expect(sendStart).toBeGreaterThan(signStart);
    const signFn = mainSrc.slice(signStart, sendStart);
    const gatePos = signFn.indexOf('runKytScreenedAction');
    const signPos = signFn.indexOf('signWithAegisPqKeystoreFromVault');
    expect(gatePos).toBeGreaterThan(-1);
    expect(signPos).toBeGreaterThan(-1);
    expect(gatePos).toBeLessThan(signPos);

    // handleBuild: KYT gate precedes buildTransaction.
    const buildStart = mainSrc.indexOf('async function handleBuild');
    expect(buildStart).toBeGreaterThan(-1);
    const buildFn = mainSrc.slice(buildStart, signStart);
    expect(buildFn.indexOf('runKytScreenedAction')).toBeGreaterThan(-1);
    expect(buildFn.indexOf('runKytScreenedAction')).toBeLessThan(
      buildFn.indexOf('buildTransaction(')
    );

    // TON Connect Send: KYT gate precedes sendFn(request).
    const sendEnd = mainSrc.indexOf('function bytesToHexLowerLocal');
    const sendFn = mainSrc.slice(sendStart, sendEnd);
    expect(sendFn.indexOf('runKytScreenedAction')).toBeGreaterThan(-1);
    expect(sendFn.indexOf('runKytScreenedAction')).toBeLessThan(
      sendFn.indexOf('sendFn(request)')
    );
    expect(mainSrc).toContain('screenTransactionActors');

    // V1 -> V2 migration: KYT gate precedes both BOC builders.
    const migStart = mainSrc.indexOf('async function handleBuildMigrationStep1');
    const migEnd = mainSrc.indexOf('function buildMigrationSectionElement');
    expect(migStart).toBeGreaterThan(-1);
    expect(migEnd).toBeGreaterThan(migStart);
    const migFn = mainSrc.slice(migStart, migEnd);
    expect(migFn.indexOf('runKytScreenedAction')).toBeGreaterThan(-1);
    expect(migFn.indexOf('runKytScreenedAction')).toBeLessThan(
      migFn.indexOf('buildMigrationStep1ExitTx')
    );
    const step1Builder = migFn.indexOf('buildMigrationStep1ExitTx');
    const step2Builder = migFn.indexOf('buildMigrationStep2DepositTx');
    expect(step1Builder).toBeGreaterThan(-1);
    expect(step2Builder).toBeGreaterThan(step1Builder);
    expect(migFn.indexOf('runKytScreenedAction', step1Builder)).toBeGreaterThan(-1);
    expect(migFn.indexOf('runKytScreenedAction', step1Builder)).toBeLessThan(step2Builder);

    // Zero vendor API keys / vendor endpoints in browser sources.
    for (const relative of [
      'src/kytClient.ts',
      'src/main.ts',
      'src/migrationPanel.ts',
      'src/apiClient.ts',
    ]) {
      const text = fs.readFileSync(path.join(tmaRoot, relative), 'utf8');
      expect(text).not.toMatch(/api\.chainalysis\.com/i);
      expect(text).not.toMatch(/api\.trmlabs\.com/i);
      expect(text).not.toContain('KYT_API_KEY');
      expect(text).not.toContain('X-API-Key');
    }

    // kytClient.ts is DOM-free and free of dangerous sinks.
    expect(kytSrc).toContain('parseKytScreenResponse');
    expect(kytSrc).toContain('screenTransactionActors');
    expect(kytSrc).toContain('runKytGatedAction');
    expect(kytSrc).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new\s+Function/);
    expect(kytSrc).not.toContain('localStorage');
    expect(kytSrc).not.toContain('sessionStorage');

    // Infra synthetic denylist example contains only clearly labeled demo data.
    const exampleDenylist = JSON.parse(
      fs.readFileSync(
        path.resolve(__dirname, '../../infra/kyt-denylist.example.json'),
        'utf8'
      )
    );
    expect(exampleDenylist.notice).toMatch(/SYNTHETIC DEMO/i);
    expect(exampleDenylist.entries).toHaveLength(1);
    expect(exampleDenylist.entries[0].address).toBe(SANCTIONED);
    expect(exampleDenylist.entries[0].categories).toEqual(['sanctions', 'exploit']);
    expect(exampleDenylist.entries[0].riskLevel).toBe('severe');
    expect(exampleDenylist.entries[0].reason).toMatch(/Synthetic demo/i);
  });
});

// ============================================================
// SIM E2E remediation regression suite (SIM-C1..SIM-I1 seams)
// ============================================================

describe('SIM E2E remediation regressions', () => {
  beforeEach(() => {
    installInProcessNavigatorLocks();
  });

  afterEach(() => {
    restoreTestNavigator();
  });

  const ownerAddr = new Address(0, Buffer.from('11'.repeat(32), 'hex'));
  const recipientAddr = new Address(0, Buffer.from('22'.repeat(32), 'hex'));
  const poolAddr = new Address(0, Buffer.from('33'.repeat(32), 'hex'));
  const v1PoolAddr = new Address(0, Buffer.from('61'.repeat(32), 'hex'));
  const v2PoolAddr = new Address(0, Buffer.from('62'.repeat(32), 'hex'));
  const v1PosAddr = new Address(0, Buffer.from('63'.repeat(32), 'hex'));
  const v2PosAddr = new Address(0, Buffer.from('64'.repeat(32), 'hex'));
  const futureValidUntil = Math.floor(Date.now() / 1000) + 600;

  function makeSig(leafIdx = 3, validUntil = futureValidUntil): WotsSignatureInput {
    return {
      counter: 9,
      leafIdx,
      validUntil,
      chains: Array.from({ length: 136 }, (_, i) => new Uint8Array(32).fill((i + 1) & 0xff)),
      authPath: Array.from({ length: 12 }, (_, i) => new Uint8Array(32).fill((i + 11) & 0xff)),
    };
  }

  it('SIM-H2 parses multiple V1/V2 positions per market and selects V1 strictly by poolAddress', () => {
    const basePos = {
      marketId: 0,
      marketName: 'TON / USDT',
      colAmount: '100',
      supAmount: '2',
      debtAmount: '3',
      healthFactor: 1.2,
      pendingWdCol: '0',
      pendingWdSup: '0',
    };
    const raw = {
      address: ownerAddr.toRawString(),
      xmssHeight: 0,
      xmssRootHex: '',
      networkId: -3,
      tep911BackupHash: null,
      slots: [],
      positions: [
        {
          ...basePos,
          positionAddress: v1PosAddr.toRawString(),
          poolAddress: v1PoolAddr.toRawString(),
          isSunset: true,
          refundL: '1500',
          refundC: '2500',
        },
        {
          ...basePos,
          colAmount: '50',
          debtAmount: '0',
          positionAddress: v2PosAddr.toRawString(),
          poolAddress: v2PoolAddr.toRawString(),
          isSunset: false,
          refundL: '0',
          refundC: '0',
        },
      ],
    };
    const parsed = parseUserAccountResponse(raw);
    expect(parsed.positions).toHaveLength(2);
    expect(parsed.positions.map((p) => p.poolAddress)).toEqual([
      v1PoolAddr.toRawString(),
      v2PoolAddr.toRawString(),
    ]);
    expect(parsed.positions[0].isSunset).toBe(true);
    expect(parsed.positions[0].refundL).toBe('1500');
    expect(parsed.positions[0].refundC).toBe('2500');
    expect(parsed.networkId).toBe(-3);

    // Duplicate (marketId, poolAddress) pair is rejected; same market with a
    // distinct poolAddress is accepted.
    expect(() =>
      parseUserAccountResponse({
        ...raw,
        positions: [raw.positions[0], { ...raw.positions[0] }],
      })
    ).toThrow(/duplicate position for marketId 0/);

    const selectedV1 = selectV1MigrationPosition(parsed.positions, 0, v1PoolAddr.toRawString());
    expect(selectedV1?.positionAddress).toBe(v1PosAddr.toRawString());
    const selectedV2 = selectPositionForPool(parsed.positions, 0, v2PoolAddr.toRawString());
    expect(selectedV2?.positionAddress).toBe(v2PosAddr.toRawString());
    // Never falls back to V2's UserPosition when selecting the V1 pool.
    expect(selectV1MigrationPosition(parsed.positions, 0, v1PoolAddr.toRawString())?.positionAddress)
      .not.toBe(v2PosAddr.toRawString());
    expect(selectV1MigrationPosition(parsed.positions, 0, `0:${'99'.repeat(32)}`)).toBeNull();
  });

  it('SIM-C2 parses/fetches live oracle dual proofs and validates before PQ signing', async () => {
    const demoProof = buildDemoOracleDualProof(0);
    const json = {
      marketId: demoProof.marketId,
      epochId: demoProof.epochId,
      epochRootHex: demoProof.epochRootHex,
      colFeedId: demoProof.colFeedId,
      loanFeedId: demoProof.loanFeedId,
      colPriceWad: demoProof.colPriceWad,
      loanPriceWad: demoProof.loanPriceWad,
      sampleTs: demoProof.sampleTs,
      dualProofBocBase64: demoProof.dualProofBocBase64,
    };
    const calls: string[] = [];
    const client = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async (url) => {
        calls.push(url);
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify(json),
        };
      },
    });
    const proof = await client.fetchOracleDualProof(0);
    expect(calls).toEqual(['https://indexer.example.com/api/v1/oracle/proof/0']);
    expect(proof.colFeedId).toBe(0);
    expect(proof.loanFeedId).toBe(1);
    expect(proof.dualProofCell.equals(demoProof.dualProofCell)).toBe(true);
    expect(() => parseOracleDualProofResponse(1, json)).toThrow(/marketId/);
    expect(() =>
      parseOracleDualProofResponse(0, { ...json, dualProofBocBase64: 'not base64!' })
    ).toThrow(/dualProofBocBase64/);

    const demo = createIndexerClient({ mode: 'demo' });
    const demoFetched = await demo.fetchOracleDualProof(2);
    expect(demoFetched.colFeedId).toBe(2);
    expect(demoFetched.loanFeedId).toBe(0);
    expect(demoFetched.dualProofCell.refs.length).toBe(2);

    const proofCell = beginCell().endCell();
    const baseCtx = {
      marketId: 0,
      action: 'borrow' as const,
      amount: 1000n,
      owner: ownerAddr,
      userPositionAddress: new Address(0, Buffer.from('44'.repeat(32), 'hex')),
      oracleDualProof: proofCell,
      validUntil: futureValidUntil,
      leafIdx: 2,
      nowSec: Math.floor(Date.now() / 1000),
      market: { paused: false, haltedInsolvent: false, sunsetMode: false, securityGuards: null },
    };
    expect(validateActionPreSign(baseCtx)).toBeNull();
    expect(validateActionPreSign({ ...baseCtx, oracleDualProof: null })).toMatch(/Oracle dual/);
    expect(
      validateActionPreSign({
        ...baseCtx,
        market: { ...baseCtx.market, paused: true },
      })
    ).toMatch(/paused/);
    expect(
      validateActionPreSign({
        ...baseCtx,
        market: { ...baseCtx.market, sunsetMode: true },
      })
    ).toMatch(/sunset/);
    expect(
      validateActionPreSign({
        ...baseCtx,
        amount: 2000n,
        market: {
          ...baseCtx.market,
          securityGuards: { maxSingleBorrow: '1000', maxSingleWithdraw: '500' },
        },
      })
    ).toMatch(/maxSingleBorrow/);
    expect(
      validateActionPreSign({
        ...baseCtx,
        action: 'withdraw_col',
        hasDebt: true,
        oracleDualProof: null,
      })
    ).toMatch(/Oracle dual/);
    expect(
      validateActionPreSign({
        ...baseCtx,
        action: 'withdraw_sup',
        validUntil: Math.floor(Date.now() / 1000) - 1,
      })
    ).toMatch(/validUntil/);
    expect(validateActionPreSign({ ...baseCtx, leafIdx: undefined })).toMatch(/leafIdx/);

    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const signStart = mainSrc.indexOf('async function handleSignAndBuild');
    const sendStart = mainSrc.indexOf('async function handleTonConnectSend');
    const signFn = mainSrc.slice(signStart, sendStart);
    expect(signFn.indexOf('makeBuildParams')).toBeGreaterThan(-1);
    expect(signFn.indexOf('makeBuildParams')).toBeLessThan(
      signFn.indexOf('signWithAegisPqKeystoreFromVault')
    );
    expect(mainSrc).toContain('validateActionPreSign');
    expect(mainSrc).toContain('fetchOracleDualProof');
    expect(mainSrc).toContain('oracleDualProof');
  });

  it('SIM-C3 derives user jetton wallet addresses for layout 0/1 and routes TON Connect Send', () => {
    const walletCode = beginCell().storeUint(0x1234abcd, 32).endCell();
    const walletCodeB64 = walletCode.toBoc().toString('base64');
    const owner = ownerAddr;
    const master = poolAddr;
    // Independent wrapper-parity derivation.
    const data0Silent = beginCell()
      .storeCoins(0n)
      .storeAddress(owner)
      .storeAddress(master)
      .storeBit(false)
      .storeRef(walletCode)
      .endCell();
    const expected0Silent = contractAddress(0, { code: walletCode, data: data0Silent });
    const data0Plain = beginCell()
      .storeCoins(0n)
      .storeAddress(owner)
      .storeAddress(master)
      .storeRef(walletCode)
      .endCell();
    const expected0Plain = contractAddress(0, { code: walletCode, data: data0Plain });
    const data1 = beginCell()
      .storeUint(0, 4)
      .storeCoins(0n)
      .storeAddress(owner)
      .storeAddress(master)
      .endCell();
    const expected1 = contractAddress(0, { code: walletCode, data: data1 });

    expect(
      deriveUserJettonWalletAddress({
        owner,
        master,
        walletCode,
        layout: 0,
        hasSilentBounceFlag: true,
      }).equals(expected0Silent)
    ).toBe(true);
    expect(
      deriveUserJettonWalletAddress({
        owner,
        master,
        walletCode: walletCodeB64,
        layout: 0,
      }).equals(expected0Plain)
    ).toBe(true);
    expect(
      deriveUserJettonWalletAddress({
        owner,
        master,
        walletCode,
        layout: 1,
      }).equals(expected1)
    ).toBe(true);
    expect(expected0Silent.equals(expected1)).toBe(false);

    const derived = buildSupplyTx({
      marketId: 0,
      opId: 1n,
      amount: 1000n,
      owner,
      poolAddress: poolAddr,
      jettonMasterAddress: master,
      jettonWalletCode: walletCodeB64,
      jettonLayout: 1,
    });
    expect(derived.userJettonWalletAddress?.equals(expected1)).toBe(true);
    expect(derived.destinationAddress?.equals(expected1)).toBe(true);
    expect(derived.poolAddress?.equals(poolAddr)).toBe(true);
    expect(derived.userJettonWalletAddress?.equals(poolAddr)).toBe(false);

    const explicitWallet = new Address(0, Buffer.from('77'.repeat(32), 'hex'));
    const explicit = buildSupplyTx({
      marketId: 0,
      opId: 1n,
      amount: 1000n,
      owner,
      poolAddress: poolAddr,
      userJettonWalletAddress: explicitWallet,
      jettonMasterAddress: master,
      jettonWalletCode: walletCodeB64,
      jettonLayout: 1,
    });
    expect(explicit.userJettonWalletAddress?.equals(explicitWallet)).toBe(true);

    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const destFnStart = mainSrc.indexOf('function resolveTonConnectDestination');
    const destFnEnd = mainSrc.indexOf('async function handleTonConnectSend');
    const destFn = mainSrc.slice(destFnStart, destFnEnd);
    expect(destFn).toContain('isJettonAction(built.action)');
    expect(destFn).toContain('built.userJettonWalletAddress');
    expect(destFn).toContain('never be sent to the Pool contract');
    expect(destFn.indexOf('built.userJettonWalletAddress')).toBeLessThan(
      destFn.indexOf('built.poolAddress')
    );
  });

  it('SIM-H1/SIM-L1/L2 refuses deterministic placeholders in Live Mode and requires validUntil/leafIdx unless preview', () => {
    const placeholder = getDefaultUserPositionAddress(0);
    expect(isDeterministicUserPositionPlaceholder(placeholder, 0)).toBe(true);
    expect(isDeterministicUserPositionPlaceholder(ownerAddr, 0)).toBe(false);
    const liveErr = validateActionPreSign({
      marketId: 0,
      action: 'withdraw_col',
      amount: 100n,
      owner: ownerAddr,
      userPositionAddress: placeholder,
      oracleDualProof: beginCell().endCell(),
      validUntil: futureValidUntil,
      leafIdx: 0,
      liveMode: true,
      nowSec: Math.floor(Date.now() / 1000),
      market: { paused: false, haltedInsolvent: false, sunsetMode: false, securityGuards: null },
    });
    expect(liveErr).toMatch(/placeholder/);

    const base = {
      marketId: 0,
      action: 'borrow' as const,
      opId: 5n,
      amount: 100n,
      owner: ownerAddr,
      userPositionAddress: new Address(0, Buffer.from('44'.repeat(32), 'hex')),
      oracleDualProof: beginCell().endCell(),
      signature: makeSig(3),
    };
    expect(() => buildTransaction(base)).toThrow(/validUntil|leafIdx/);
    expect(() =>
      buildTransaction({
        ...base,
        leafIdx: 3,
        validUntil: Math.floor(Date.now() / 1000) - 10,
      })
    ).toThrow(/greater than now/);
    expect(() => buildTransaction({ ...base, validUntil: futureValidUntil })).toThrow(/leafIdx/);
    const preview = buildTransaction({
      marketId: 0,
      action: 'borrow',
      opId: 5n,
      amount: 100n,
      owner: ownerAddr,
      preview: true,
    });
    expect(preview.isPreview).toBe(true);
    expect(preview.signed).toBe(false);
    expect(preview.oracleProofPlaceholder).toBe(true);
    const signed = buildTransaction({
      ...base,
      leafIdx: 3,
      validUntil: futureValidUntil,
    });
    expect(signed.isPreview).toBe(false);
    expect(signed.signed).toBe(true);
    expect(signed.pqMessage?.leafIdx).toBe(3);
    expect(signed.pqMessage?.validUntil).toBe(futureValidUntil);

    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(mainSrc).not.toMatch(/walletAdapter\.address\?\.raw\s*\?\?\s*DEMO_ADDRESS\.raw/);
    expect(mainSrc).toContain('Connect a wallet');
    expect(mainSrc).toContain('resolveActivePositionRecord');
    expect(mainSrc).toContain('isDeterministicUserPositionPlaceholder');
    expect(mainSrc).toContain('isSunset !== true');
    expect(mainSrc).toContain('preview: true');
  });

  it('SIM-H3 builds signed migration Step 1 exits with leafIdx/validUntil/proof/networkId and sends via TON Connect', () => {
    const market = {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: v2PoolAddr.toRawString(),
      activeCodeHash: 'ab'.repeat(32),
      sunsetVersion: 1,
      sunsetPoolAddr: v1PoolAddr.toRawString(),
      migrationDeadline: 1_850_000_000,
    };
    const proofCell = beginCell().storeUint(0xdead, 16).endCell();
    const sig = makeSig(7);
    const signed = buildMigrationStep1ExitTx({
      registryMarket: market,
      asset: 'col',
      opId: 55n,
      amount: 1234n,
      owner: ownerAddr,
      recipient: recipientAddr,
      v1UserPositionAddress: v1PosAddr.toRawString(),
      liveMode: true,
      leafIdx: 7,
      validUntil: futureValidUntil,
      signature: sig,
      oracleDualProof: proofCell,
      networkId: -3,
    });
    expect(signed.tx.signed).toBe(true);
    expect(signed.tx.isPreview).toBe(false);
    expect(signed.tx.leafIdx).toBe(7);
    expect(signed.tx.validUntil).toBe(futureValidUntil);
    expect(signed.tx.pqMessage?.networkId).toBe(-3);
    expect(signed.tx.userPositionAddress?.equals(v1PosAddr)).toBe(true);
    const slice = Cell.fromBoc(Buffer.from(signed.tx.bocHex, 'hex'))[0]!.beginParse();
    expect(slice.loadUint(32)).toBe(0xae100010);
    expect(slice.loadUintBig(64)).toBe(55n);
    expect(slice.loadUintBig(128)).toBe(1234n);
    expect(slice.loadAddress().equals(recipientAddr)).toBe(true);
    slice.loadUintBig(128);
    expect(slice.loadUint(32)).toBe(7);
    expect(slice.loadUint(32)).toBe(futureValidUntil);
    slice.loadRef(); // signature
    expect(slice.loadBit()).toBe(true);
    expect(slice.loadRef().equals(proofCell)).toBe(true);

    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const migStart = mainSrc.indexOf('async function handleBuildMigrationStep1');
    const migEnd = mainSrc.indexOf('async function handleBuildMigrationStep2');
    const migFn = mainSrc.slice(migStart, migEnd);
    expect(migFn).toContain('signWithAegisPqKeystoreFromVault');
    expect(migFn).toContain('validateActionPreSign');
    expect(migFn).toContain('selectV1MigrationPosition');
    expect(migFn).toContain('oracleDualProof');
    expect(migFn).toContain('networkId');
    expect(migFn).toContain('buildMigrationStep1ExitTx');
    expect(migFn.indexOf('runKytScreenedAction')).toBeLessThan(
      migFn.indexOf('buildMigrationStep1ExitTx')
    );
    expect(migFn).not.toContain('state.userPositionAddressInput = v1UserPos');
    const panelSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/migrationPanel.ts'),
      'utf8'
    );
    expect(panelSrc).toContain('selectPositionForPool');
    expect(panelSrc).toContain('btn-migration-step1-send');
    expect(mainSrc).toContain('handleMigrationTonConnectSend');
  });

  it('SIM-M1 builds wton_wrap bodies with optional 1-click Market 0 deposit forward payload', () => {
    const amount = 2_000_000_000n;
    const wrap = buildTransaction({
      marketId: 0,
      action: 'wton_wrap',
      opId: 5n,
      amount,
      owner: ownerAddr,
      wtonMasterAddress: poolAddr,
    });
    expect(wrap.opcode).toBe(0xae600001);
    expect(wrap.requiresPqSignature).toBe(false);
    expect(wrap.wtonMasterAddress?.equals(poolAddr)).toBe(true);
    expect(wrap.destinationAddress?.equals(poolAddr)).toBe(true);
    expect(wrap.attachedTonNano).toBe(amount + TX_GAS.WTON_WRAP_GAS_RESERVE);
    const s = Cell.fromBoc(Buffer.from(wrap.bocHex, 'hex'))[0]!.beginParse();
    expect(s.loadUint(32)).toBe(0xae600001);
    expect(s.loadUintBig(64)).toBe(5n);
    expect(s.loadAddress().equals(ownerAddr)).toBe(true);
    expect(s.loadCoins()).toBe(amount);
    expect(s.loadCoins()).toBe(0n);
    expect(s.loadBit()).toBe(false);

    const oneClick = buildTransaction({
      marketId: 0,
      action: 'wton_wrap',
      opId: 6n,
      amount,
      owner: ownerAddr,
      recipient: ownerAddr,
      poolAddress: poolAddr,
      wtonMasterAddress: v1PoolAddr,
      oneClickDepositCol: true,
    });
    expect(oneClick.attachedTonNano).toBe(
      amount + TX_GAS.JETTON_FORWARD_TON + TX_GAS.WTON_WRAP_GAS_RESERVE
    );
    expect(oneClick.oneClickDepositCol).toBe(true);
    const s2 = Cell.fromBoc(Buffer.from(oneClick.bocHex, 'hex'))[0]!.beginParse();
    expect(s2.loadUint(32)).toBe(0xae600001);
    expect(s2.loadUintBig(64)).toBe(6n);
    expect(s2.loadAddress().equals(poolAddr)).toBe(true); // minted to Pool-owned wTON wallet
    expect(s2.loadCoins()).toBe(amount);
    expect(s2.loadCoins()).toBe(TX_GAS.JETTON_FORWARD_TON);
    expect(s2.loadBit()).toBe(true);
    const fwd = s2.loadRef().beginParse();
    expect(fwd.loadUint(8)).toBe(TX_OPCODES.SUBOP_DEPOSIT_COL);
    expect(fwd.loadUintBig(64)).toBe(6n);
    expect(fwd.loadAddress().equals(ownerAddr)).toBe(true);

    const payload = buildJettonForwardPayload(TX_OPCODES.SUBOP_DEPOSIT_COL, 8n, ownerAddr);
    const custom = buildTransaction({
      marketId: 0,
      action: 'wton_wrap',
      opId: 8n,
      amount,
      owner: ownerAddr,
      wtonMasterAddress: poolAddr,
      forwardPayload: payload,
    });
    expect(custom.attachedTonNano).toBe(
      amount + TX_GAS.JETTON_FORWARD_TON + TX_GAS.WTON_WRAP_GAS_RESERVE
    );
    expect(() =>
      buildTransaction({
        marketId: 0,
        action: 'wton_wrap',
        opId: 9n,
        amount,
        owner: ownerAddr,
      })
    ).toThrow(/wtonMasterAddress/);
  });

  it('SIM-M1b: 1-click native GRAM wrap forwards SUBOP_SUPPLY/DEPOSIT_COL/REPAY to the Pool', () => {
    expect(canUseOneClickWtonWrap(0, 'deposit_col')).toBe(true);
    expect(canUseOneClickWtonWrap(0, 'supply')).toBe(false);
    expect(canUseOneClickWtonWrap(0, 'repay')).toBe(false);
    expect(canUseOneClickWtonWrap(2, 'supply')).toBe(true);
    expect(canUseOneClickWtonWrap(2, 'repay')).toBe(true);
    expect(canUseOneClickWtonWrap(2, 'deposit_col')).toBe(false);
    expect(canUseOneClickWtonWrap(1, 'supply')).toBe(false);
    expect(canUseOneClickWtonWrap(1, 'deposit_col')).toBe(false);
    expect(canUseOneClickWtonWrap(1, 'repay')).toBe(false);

    const amount = 2_000_000_000n;
    const cases: Array<{
      marketId: number;
      subOp: 'supply' | 'deposit_col' | 'repay';
      code: number;
      opId: bigint;
    }> = [
      { marketId: 0, subOp: 'deposit_col', code: TX_OPCODES.SUBOP_DEPOSIT_COL, opId: 41n },
      { marketId: 2, subOp: 'supply', code: TX_OPCODES.SUBOP_SUPPLY, opId: 42n },
      { marketId: 2, subOp: 'repay', code: TX_OPCODES.SUBOP_REPAY, opId: 43n },
    ];
    for (const c of cases) {
      const built = buildTransaction({
        marketId: c.marketId,
        action: 'wton_wrap',
        opId: c.opId,
        amount,
        owner: ownerAddr,
        recipient: ownerAddr,
        poolAddress: poolAddr,
        wtonMasterAddress: v1PoolAddr,
        oneClickWtonSubOp: c.subOp,
      });
      expect(built.opcode).toBe(0xae600001);
      expect(built.destinationAddress?.equals(v1PoolAddr)).toBe(true);
      expect(built.wtonMasterAddress?.equals(v1PoolAddr)).toBe(true);
      expect(built.subOp).toBe(c.code);
      expect(built.subOpHex).toBe(`0x${c.code.toString(16).padStart(2, '0')}`);
      expect(built.attachedTonNano).toBeGreaterThan(amount);
      expect(built.attachedTonNano).toBe(
        amount + TX_GAS.JETTON_FORWARD_TON + TX_GAS.WTON_WRAP_GAS_RESERVE
      );
      expect(built.oneClickWtonSubOp).toBe(c.subOp);
      expect(built.oneClickDepositCol).toBe(c.subOp === 'deposit_col');

      const body = Cell.fromBoc(Buffer.from(built.bocHex, 'hex'))[0]!.beginParse();
      expect(body.loadUint(32)).toBe(0xae600001);
      expect(body.loadUintBig(64)).toBe(c.opId);
      expect(body.loadAddress().equals(poolAddr)).toBe(true); // mint recipient = Pool
      expect(body.loadCoins()).toBe(amount);
      expect(body.loadCoins()).toBe(TX_GAS.JETTON_FORWARD_TON);
      expect(body.loadBit()).toBe(true);
      const fwd = body.loadRef().beginParse();
      expect(fwd.loadUint(8)).toBe(c.code);
      expect(fwd.loadUintBig(64)).toBe(c.opId);
      expect(fwd.loadAddress().equals(ownerAddr)).toBe(true);
      expect(fwd.remainingBits).toBe(0);
    }

    // Backward compatibility: legacy oneClickDepositCol === oneClickWtonSubOp 'deposit_col'.
    const legacy = buildTransaction({
      marketId: 0,
      action: 'wton_wrap',
      opId: 44n,
      amount,
      owner: ownerAddr,
      recipient: ownerAddr,
      poolAddress: poolAddr,
      wtonMasterAddress: v1PoolAddr,
      oneClickDepositCol: true,
    });
    const modern = buildTransaction({
      marketId: 0,
      action: 'wton_wrap',
      opId: 44n,
      amount,
      owner: ownerAddr,
      recipient: ownerAddr,
      poolAddress: poolAddr,
      wtonMasterAddress: v1PoolAddr,
      oneClickWtonSubOp: 'deposit_col',
    });
    expect(legacy.bocHex).toBe(modern.bocHex);
    expect(legacy.attachedTonNano).toBe(modern.attachedTonNano);
    expect(legacy.oneClickDepositCol).toBe(true);
    expect(legacy.oneClickWtonSubOp).toBe('deposit_col');

    const base = {
      action: 'wton_wrap' as const,
      opId: 45n,
      amount,
      owner: ownerAddr,
      recipient: ownerAddr,
      poolAddress: poolAddr,
      wtonMasterAddress: v1PoolAddr,
    };
    expect(() =>
      buildTransaction({ ...base, marketId: 0, oneClickWtonSubOp: 'supply' })
    ).toThrow(/not supported for market 0/);
    expect(() =>
      buildTransaction({ ...base, marketId: 2, oneClickWtonSubOp: 'deposit_col' })
    ).toThrow(/not supported for market 2/);
    expect(() =>
      buildTransaction({ ...base, marketId: 1, oneClickWtonSubOp: 'supply' })
    ).toThrow(/not supported for market 1/);
    expect(() =>
      buildTransaction({
        ...base,
        marketId: 0,
        oneClickDepositCol: true,
        oneClickWtonSubOp: 'repay',
      })
    ).toThrow(/conflicts/);
  });

  it('SIM-H8 builds claim_refund bodies and exposes refundL/refundC in positions', () => {
    const claim = buildTransaction({
      marketId: 0,
      action: 'claim_refund',
      opId: 77n,
      amount: 0n,
      owner: ownerAddr,
      poolAddress: poolAddr,
      isCol: true,
    });
    expect(claim.opcode).toBe(0xae300001);
    expect(claim.requiresPqSignature).toBe(false);
    expect(claim.userPositionAddress).toBeNull();
    expect(claim.destinationAddress?.equals(poolAddr)).toBe(true);
    expect(claim.attachedTonNano).toBeGreaterThanOrEqual(120_000_000n);
    expect(claim.gasFloorNano).toBe(120_000_000n);
    const s = Cell.fromBoc(Buffer.from(claim.bocHex, 'hex'))[0]!.beginParse();
    expect(s.loadUint(32)).toBe(0xae300001);
    expect(s.loadUintBig(64)).toBe(77n);
    expect(s.loadBit()).toBe(true);
    expect(s.remainingBits).toBe(0);

    const loanClaim = buildTransaction({
      marketId: 0,
      action: 'claim_refund',
      opId: 78n,
      amount: 0n,
      owner: ownerAddr,
      poolAddress: poolAddr,
      isCol: false,
    });
    const ls = Cell.fromBoc(Buffer.from(loanClaim.bocHex, 'hex'))[0]!.beginParse();
    expect(ls.loadUint(32)).toBe(0xae300001);
    expect(ls.loadUintBig(64)).toBe(78n);
    expect(ls.loadBit()).toBe(false);
    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(mainSrc).toContain('btn-claim-refund-c');
    expect(mainSrc).toContain('btn-claim-refund-l');
    expect(mainSrc).toContain('refundL');
    expect(mainSrc).toContain('refundC');
    expect(mainSrc).toContain('handleClaimRefund');
  });

  it('SIM-M2 parses top-level and nested SecurityGuards telemetry including anchors', () => {
    const baseMarket = DEMO_MARKETS_RESPONSE.markets[0] as any;
    const topLevelOnly = {
      ...baseMarket,
      maxPriceJumpBps: 1500,
      anchorColPriceWad: '5000000000000000000',
      anchorLoanPriceWad: '1000000000000000000',
      maxSingleBorrow: '12345',
      maxSingleWithdraw: '67890',
      badDebtAutoPauseBps: 500,
    };
    delete topLevelOnly.securityGuards;
    const parsedTop = parseMarketTelemetry(topLevelOnly);
    expect(parsedTop.securityGuards).toEqual({
      maxPriceJumpBps: 1500,
      anchorColPriceWad: '5000000000000000000',
      anchorLoanPriceWad: '1000000000000000000',
      maxSingleBorrow: '12345',
      maxSingleWithdraw: '67890',
      badDebtAutoPauseBps: 500,
    });
    const nested = parseMarketTelemetry({
      ...baseMarket,
      maxPriceJumpBps: 999,
      securityGuards: {
        maxPriceJumpBps: 1500,
        anchorColPriceWad: '5400000000000000000',
        anchorLoanPriceWad: '5000000000000000000',
        maxSingleBorrow: '222',
        maxSingleWithdraw: '333',
        badDebtAutoPauseBps: 500,
      },
    });
    expect(nested.securityGuards?.maxPriceJumpBps).toBe(1500);
    expect(nested.securityGuards?.anchorColPriceWad).toBe('5400000000000000000');
    expect(nested.securityGuards?.anchorLoanPriceWad).toBe('5000000000000000000');
  });

  it('SIM-M4 converts assets to shares via virtual offsets without interest over-redemption', () => {
    // Accrued-interest V1 snapshot from audit S3: sTotal > sShares * 1e-6.
    const sTotal = 45_000_056_721n;
    const sShares = 45_000_000_000_000_000n;
    const amount = 1_000_000_000n; // 1,000 USDT (6 decimals)
    const totals = resolveMarketShareTotals(
      {
        sTotal: sTotal.toString(),
        sShares: sShares.toString(),
        cTotal: sTotal.toString(),
        cShares: sShares.toString(),
      },
      false
    );
    expect(totals).toEqual({ totalAssets: sTotal, totalShares: sShares });
    const shares = convertAssetsToShares(amount, totals.totalAssets, totals.totalShares);
    expect(shares).toBe(txToSharesFloor(amount, sTotal, sShares));
    expect(shares).toBeLessThan(amount * 1_000_000n);
    const assetsOut = txToAssetsFloor(shares, sTotal, sShares);
    expect(assetsOut).toBeLessThanOrEqual(amount);
    expect(assetsOut).toBeGreaterThan(amount - 2n);
    // Naive hardcoded *1e6 over-redeems under accrued interest.
    const naiveShares = amount * 1_000_000n;
    expect(txToAssetsFloor(naiveShares, sTotal, sShares)).toBeGreaterThan(amount);
    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(mainSrc).toContain('convertAssetsToShares');
    expect(mainSrc).toContain('resolveMarketShareTotals');
    expect(mainSrc).not.toContain('amount * 1_000_000n');
  });

  it('SIM-M5 resolves testnet networkId -3 through builder/signing/TON Connect', () => {
    expect(expectedNetworkIdForMode('testnet')).toBe(-3);
    expect(expectedNetworkIdForMode('mainnet')).toBe(-239);
    expect(expectedNetworkIdForMode('local')).toBe(-239);
    expect(expectedNetworkIdForMode('demo')).toBe(-239);
    expect(resolveNetworkId({ mode: 'testnet' })).toBe(-3);
    expect(resolveNetworkId({ mode: 'local' })).toBe(-239);
    // On-chain metadata matching the active mode is accepted...
    expect(resolveNetworkId({ mode: 'testnet', onChainNetworkId: -3 })).toBe(-3);
    expect(resolveNetworkId({ mode: 'local', onChainNetworkId: -239 })).toBe(-239);
    // ...but a stale/wrong-chain indexer networkId is ignored in favor of the
    // active mode's chain id (never sign -239 for a Testnet session).
    expect(resolveNetworkId({ mode: 'testnet', onChainNetworkId: -239 })).toBe(-3);
    // Legacy local/custom modes keep accepting valid on-chain/configured ids
    // (e.g. root index.html against a testnet indexer with -3).
    expect(resolveNetworkId({ mode: 'local', onChainNetworkId: -3 })).toBe(-3);
    expect(resolveNetworkId({ mode: 'custom', configuredNetworkId: -3 })).toBe(-3);
    expect(resolveNetworkId({ mode: 'custom', onChainNetworkId: -3 })).toBe(-3);
    expect(resolveNetworkId({ mode: 'testnet', configuredNetworkId: -239 })).toBe(-3);
    expect(resolveNetworkId({ configuredNetworkId: -3 })).toBe(-3);
    expect(resolveNetworkId({ onChainNetworkId: -3 })).toBe(-3);
    const built = buildBorrowTx({
      marketId: 0,
      opId: 11n,
      amount: 100n,
      owner: ownerAddr,
      recipient: recipientAddr,
      userPositionAddress: new Address(0, Buffer.from('44'.repeat(32), 'hex')),
      leafIdx: 1,
      validUntil: futureValidUntil,
      signature: makeSig(1),
      oracleDualProof: beginCell().endCell(),
      networkId: -3,
    });
    expect(built.pqMessage?.networkId).toBe(-3);
    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(mainSrc).toContain('resolveNetworkId');
    expect(mainSrc).toContain('currentNetworkId');
    expect(mainSrc).not.toContain('networkId: DEFAULT_NETWORK_ID');
    expect(mainSrc).not.toContain('network: String(DEFAULT_NETWORK_ID)');
    expect(mainSrc).toContain('preview.pqMessage.networkId');
  });

  it('SIM-M6 generates CSPRNG unique opIds (never timestamp-derived)', () => {
    const ids = new Set<bigint>();
    for (let i = 0; i < 64; i++) {
      const id = generateRandomOpId(ids);
      expect(typeof id).toBe('bigint');
      expect(id).toBeGreaterThan(0n);
      expect(id).toBeLessThanOrEqual(0xffffffffffffffffn);
      expect(ids.has(id)).toBe(false);
      ids.add(id);
    }
    expect(ids.size).toBe(64);
    const mainSrc = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(mainSrc).not.toContain('opCounter');
    expect(mainSrc).not.toContain('BigInt(Date.now())');
    expect(mainSrc).toContain('generateRandomOpId');
    expect(mainSrc).toContain('issuedOpIds');
  });

  it('SIM-H7 serializes concurrent vault signers via navigator.locks.request without legacy localStorage lease', async () => {
    const realWasm = await loadAegisWasm(REAL_WASM_PATH);
    const lockMock = installInProcessNavigatorLocks();
    const passphrase = 'sim-h7-lock-pass';
    const ks = await createAegisPqKeystore({
      masterSeed: u8(0x66),
      pkSeed: u8(0x77),
      height: 4,
      passphrase,
      wasm: realWasm,
    });
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    vault.saveKeystore(ks);
    const snapA = vault.loadKeystore()!;
    const snapB = vault.loadKeystore()!;
    const message = {
      workchain: 0,
      contractAddr: u8(0x44),
      networkId: -239,
      validUntil: futureValidUntil,
      payloadHash: u8(0x55),
    };
    const results = await Promise.allSettled([
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: snapA,
        passphrase,
        slot: 0,
        message,
        wasm: realWasm,
      }),
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: snapB,
        passphrase,
        slot: 0,
        message,
        wasm: realWasm,
      }),
    ]);
    expect(lockMock.calls).toEqual([AEGIS_KEYSTORE_LOCK_NAME, AEGIS_KEYSTORE_LOCK_NAME]);
    const fulfilled = results.filter(
      (r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof signWithAegisPqKeystoreFromVault>>> =>
        r.status === 'fulfilled'
    );
    const rejected = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(fulfilled[0].value.reservation.leafIdx).toBe(0);
    expect(rejected[0].reason).toBeInstanceOf(StaleKeystoreError);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(1);
    expect(storage.getItem(`aegis-pq-lock:${AEGIS_KEYSTORE_LOCK_NAME}`)).toBeNull();

    const pqSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/pqKeystore.ts'),
      'utf8'
    );
    expect(pqSrc).toContain('KeystoreLockUnavailableError');
    expect(pqSrc).toContain('withInProcessKeystoreMutex');
    expect(pqSrc).not.toContain('withStorageBackedKeystoreLease');
    expect(pqSrc).not.toContain('aegis-pq-lock:');
  }, 60000);

  it('#74b M-02 fails closed with KeystoreLockUnavailableError when navigator.locks is missing', async () => {
    const realWasm = await loadAegisWasm(REAL_WASM_PATH);
    const passphrase = 'm02-missing-locks-pass';
    const ks = await createAegisPqKeystore({
      masterSeed: u8(0x68),
      pkSeed: u8(0x79),
      height: 4,
      passphrase,
      wasm: realWasm,
    });
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    vault.saveKeystore(ks);
    const snapshot = vault.loadKeystore()!;
    const storageBefore = Array.from(storage.items.entries());
    const setItemCalls: string[] = [];
    const originalSetItem = storage.setItem.bind(storage);
    storage.setItem = (key, value) => {
      setItemCalls.push(key);
      originalSetItem(key, value);
    };
    let leafSignCalls = 0;
    const countingWasm: AegisWasmLike = {
      computeXmssRoot: (p) => realWasm.computeXmssRoot(p),
      msgHash: (p) => realWasm.msgHash!(p),
      signWots: (p) => {
        leafSignCalls++;
        return realWasm.signWots(p);
      },
      verifyWots: (p) => realWasm.verifyWots(p),
    };
    const message = {
      workchain: 0,
      contractAddr: u8(0x44),
      networkId: -239,
      validUntil: futureValidUntil,
      payloadHash: u8(0x55),
    };

    // Simulate older WebViews where navigator.locks is unavailable.
    setTestNavigator({});
    let lockOperationRan = false;
    await expect(
      withAegisKeystoreLock(async () => {
        lockOperationRan = true;
        return 1;
      })
    ).rejects.toBeInstanceOf(KeystoreLockUnavailableError);
    expect(lockOperationRan).toBe(false);

    await expect(
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: snapshot,
        passphrase,
        slot: 0,
        message,
        wasm: countingWasm,
      })
    ).rejects.toBeInstanceOf(KeystoreLockUnavailableError);
    expect(leafSignCalls).toBe(0);
    expect(setItemCalls).toEqual([]);
    expect(vault.loadKeystore()).toEqual(ks);
    expect(Array.from(storage.items.entries())).toEqual(storageBefore);
    expect(storage.getItem(`aegis-pq-lock:${AEGIS_KEYSTORE_LOCK_NAME}`)).toBeNull();
  }, 60000);
});

// ============================================================
// TMA Optical Liquid Glass redesign invariants
// ============================================================

describe('TMA Optical Liquid Glass redesign invariants (locked preset / CSP)', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');

  function walkFiles(dir: string): string[] {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walkFiles(full));
      else if (entry.isFile()) out.push(full);
    }
    return out.sort();
  }

  it('omits the Shader Lab / FPS pill and 3D vault renderer remnants across src/tma', () => {
    const textFiles = walkFiles(tmaRoot).filter((file) => !/\.(wasm|woff2|png)$/i.test(file));
    const forbidden = [
      'shaderLabToggle',
      'shaderLabPopover',
      'fpsCounter',
      'vault3dCanvas',
      'VAULT.MESH 3D CORE',
    ];
    for (const file of textFiles) {
      const text = fs.readFileSync(file, 'utf8');
      for (const token of forbidden) {
        expect({
          file: path.relative(tmaRoot, file),
          token,
          hit: text.includes(token),
        }).toEqual({
          file: path.relative(tmaRoot, file),
          token,
          hit: false,
        });
      }
    }
  });

  it('locks asciiShader.ts defaults to FLOW / PRISM / MED [12, 16] / 82% and glass 14 / 14', () => {
    expect(ASCII_SHADER_LOCKED_CONFIG.pattern).toBe(0);
    expect(ASCII_SHADER_LOCKED_CONFIG.pattern).toBe(ASCII_PATTERN_FLOW);
    expect(ASCII_SHADER_LOCKED_CONFIG.palette).toBe(1);
    expect(ASCII_SHADER_LOCKED_CONFIG.palette).toBe(ASCII_PALETTE_PRISM);
    expect(ASCII_SHADER_LOCKED_CONFIG.cellPreset).toBe(1);
    expect(ASCII_SHADER_LOCKED_CONFIG.cellPreset).toBe(ASCII_CELL_MED);
    expect(ASCII_CELL_PRESETS[ASCII_SHADER_LOCKED_CONFIG.cellPreset]).toEqual([12, 16]);
    expect(Array.from(ASCII_SHADER_LOCKED_CONFIG.cellSize)).toEqual([12, 16]);
    expect(ASCII_SHADER_LOCKED_CONFIG.intensity).toBe(0.82);
    expect(ASCII_BG_INTENSITY).toBe(0.82);

    const css = fs.readFileSync(path.join(tmaRoot, 'src/styles.css'), 'utf8');
    const html = fs.readFileSync(path.join(tmaRoot, 'index.html'), 'utf8');
    expect(css).toContain('--glass-blur: 14px');
    expect(html).toMatch(/<feDisplacementMap[^>]*scale="14"/);
  });

  it('enforces strict CSP, zero .style., zero dangerous sinks and zero external CDN URLs', () => {
    const files = [
      path.join(tmaRoot, 'index.html'),
      ...walkFiles(path.join(tmaRoot, 'src')).filter((file) => !/\.(wasm|woff2|png)$/i.test(file)),
    ];
    const bannedPatterns = [
      /innerHTML/i,
      /outerHTML/i,
      /insertAdjacentHTML/i,
      /document\.write/i,
      /eval\s*\(/,
      /new\s+Function/i,
      /setAttribute\s*\(\s*['"]style['"]/i,
      /\.style\s*\./,
    ];
    const cdnPattern =
      /cdn\.tailwindcss\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com/i;
    for (const file of files) {
      const text = fs.readFileSync(file, 'utf8');
      for (const pattern of bannedPatterns) {
        expect({
          file: path.relative(tmaRoot, file),
          pattern: String(pattern),
          hit: pattern.test(text),
        }).toEqual({
          file: path.relative(tmaRoot, file),
          pattern: String(pattern),
          hit: false,
        });
      }
      expect({
        file: path.relative(tmaRoot, file),
        cdn: cdnPattern.test(text),
      }).toEqual({
        file: path.relative(tmaRoot, file),
        cdn: false,
      });
    }

    const html = fs.readFileSync(path.join(tmaRoot, 'index.html'), 'utf8');
    expect(html).toContain(
      "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' https:; img-src 'self' data:; object-src 'none'; base-uri 'self';"
    );
    expect(html).not.toMatch(/<script\b(?![^>]*\bsrc=)[^>]*>/i);
    expect(html).not.toMatch(/\son[a-z][a-z0-9_-]*\s*=/i);
  });

  it('links local bundled fonts.css and keeps the rebuilt glass navbar + refund/migration controls', () => {
    const html = fs.readFileSync(path.join(tmaRoot, 'index.html'), 'utf8');
    expect(html).toContain('<link rel="stylesheet" href="./src/fonts.css" />');
    const fontLinks = html.match(/href="\.\/src\/fonts\.css"/g) ?? [];
    const styleLinks = html.match(/href="\.\/src\/styles\.css"/g) ?? [];
    expect(fontLinks).toHaveLength(1);
    expect(styleLinks).toHaveLength(1);
    expect(html.indexOf('./src/fonts.css')).toBeLessThan(html.indexOf('./src/styles.css'));

    const main = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    expect(main).toContain("el('header', 'glass-card nav-bar')");
    expect(main).toContain("header.id = 'liquidNav'");
    expect(main).toContain('btn-toggle-demo-upgrade');
    expect(main).toContain('btn-claim-refund-c');
    expect(main).toContain('btn-claim-refund-l');
  });
});

describe('TMA 5-page hash-routed showcase architecture', () => {
  it('implements all 5 hash routes and hashchange navigation', () => {
    const main = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/main.ts'),
      'utf8'
    );
    expect(main).toContain("type UiRoute = 'home' | 'markets' | 'terminal' | 'vault' | 'security'");
    expect(main).toContain('function parseRouteFromHash');
    expect(main).toContain('function navigate(');
    expect(main).toContain('route:');
    expect(main).toContain("return '#/';");
    expect(main).toContain("return '#/markets';");
    expect(main).toContain("return '#/terminal';");
    expect(main).toContain("return '#/vault';");
    expect(main).toContain("return '#/security';");
    expect(main).toContain("addEventListener('hashchange'");
    expect(main).toContain('window.location.hash');
    expect(main).toContain('window.scrollTo(0, 0)');
    expect(main).toContain('syncRouteFromHash');
    expect(main).toContain("if (state.route === 'markets') return buildMarketsPage();");
    expect(main).toContain("if (state.route === 'terminal') return buildTerminalPage();");
    expect(main).toContain("if (state.route === 'vault') return buildVaultPage();");
    expect(main).toContain("if (state.route === 'security') return buildSecurityPage();");
  });
});

describe('TMA — landing/app nav split, live IRM wiring, persistent panels', () => {
  it('routes #/app/* canonically, wires deriveRStarAprPct into the IRM card, and persists openPanels', () => {
    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(main).toContain("return '#/app/markets';");
    expect(main).toContain("return '#/app/terminal';");
    expect(main).toContain("return '#/app/keys';");
    expect(main).toContain("return '#/app/security';");
    expect(main).toContain("cleaned === 'app/markets'");
    expect(main).toContain("cleaned === 'app/keys'");
    expect(main).toContain('deriveRStarAprPct');
    expect(main).toContain('anchorUtilPct: market.utilizationPct');
    expect(main).toContain('anchorBorrowAprPct: metrics.borrowAprPct');
    expect(main).toContain('currentUtilPct: market.utilizationPct');
    expect(main).toContain('openPanels: new Set<string>()');
    expect(main).toContain('function togglePanel(');
    expect(main).toContain("state.openPanels.add('output')");
    expect(main).not.toContain('<details');
    expect(main).not.toContain('FIG.0');
    expect(main).not.toContain('7 COLUMNS');
  });
});

describe('Standalone Aegis App invariants (app.html / app.css / appMain.ts)', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');

  it('keeps strict CSP, local self-hosted links and zero inline markup in app.html', () => {
    const html = fs.readFileSync(path.join(tmaRoot, 'app.html'), 'utf8');
    const cspMatch = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/);
    expect(cspMatch).not.toBeNull();
    const csp = cspMatch![1];
    expect(csp).toBe(
      "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' https: wss:; img-src 'self' data: https:; font-src 'self' data:; object-src 'none'; base-uri 'self';"
    );
    expect(csp).not.toContain("'unsafe-inline'");
    expect(csp).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'self'");
    expect(csp).not.toContain("'unsafe-eval'");
    expect(html).toContain('href="./favicon.svg"');
    expect(html).toContain('href="./src/fonts.css"');
    expect(html).toContain('href="./src/app.css"');
    expect(html).toContain('src="./src/appMain.ts"');
    expect(html).not.toMatch(/<script\b(?![^>]*\bsrc=)[^>]*>/i);
    expect(html).not.toMatch(/<style\b/i);
    expect(html).not.toMatch(/\son[a-z][a-z0-9_-]*\s*=/i);
    // Allow SEO <link rel="canonical" href="https://..."> while still rejecting any external loaded asset URL.
    const htmlWithoutCanonical = html.replace(/<link\s+rel=["']canonical["'][^>]*>/gi, '');
    expect(htmlWithoutCanonical).not.toMatch(/(?:src|href)\s*=\s*["']https?:\/\//i);
  });

  it('uses 28px frosted glass with zero nav glare rules and zero external URLs in app.css', () => {
    const css = fs.readFileSync(path.join(tmaRoot, 'src/app.css'), 'utf8');
    expect(css).toContain('--glass-blur: 28px');
    expect(css).not.toMatch(/\.app-nav::after/);
    expect(css).not.toMatch(/\.app-nav::before/);
    expect(css).not.toMatch(/https?:\/\//i);
  });

  it('locks the standalone app ASCII preset to GRID / MONO / MED / 82%', () => {
    expect(ASCII_APP_LOCKED_CONFIG.pattern).toBe(2);
    expect(ASCII_APP_LOCKED_CONFIG.palette).toBe(2);
    expect(ASCII_APP_LOCKED_CONFIG.cellPreset).toBe(1);
    expect(Array.from(ASCII_APP_LOCKED_CONFIG.cellSize)).toEqual([12, 16]);
    expect(ASCII_APP_LOCKED_CONFIG.intensity).toBe(0.82);
    expect(ASCII_APP_LOCKED_CONFIG).toEqual({
      pattern: 2,
      palette: 2,
      cellPreset: 1,
      cellSize: [12, 16],
      intensity: 0.82,
    });
  });

  it('ships self-hosted PNG token icons with valid PNG magic bytes', () => {
    for (const symbol of ['ton', 'usdt', 'tston', 'ston']) {
      const file = path.join(tmaRoot, 'public/tokens', `${symbol}.png`);
      expect(fs.existsSync(file)).toBe(true);
      const head = fs.readFileSync(file).subarray(0, 4);
      expect(Array.from(head)).toEqual([0x89, 0x50, 0x4e, 0x47]);
      expect(fs.statSync(file).size).toBeLessThanOrEqual(64 * 1024);
    }
  });

  it('wires official tokenIcons into appMain.ts with strict DOM-only APIs', () => {
    const main = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
    expect(main).toContain("from './tokenIcons'");
    expect(main).toMatch(/initAsciiShader\(\{[^}]*preset:\s*'app'[^}]*\}\)/);
    expect(main).not.toContain('<details');
    expect(main).not.toMatch(/\.style\./);
    expect(main).not.toMatch(/innerHTML/);
    expect(main).not.toContain('Launch App');
  });

  it('cached tradeCtx wallet getters stay live after TON Connect and production popover keeps PQ signing link', async () => {
    const appMain = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');

    // Execute the actual memoized cachedTradeCtx object literal with a mutable
    // wallet adapter stub: getters must reflect connection changes after cache.
    const literalStart = appMain.indexOf('cachedTradeCtx = {');
    expect(literalStart).toBeGreaterThan(-1);
    const literalEnd = appMain.indexOf('\n  };\n  return cachedTradeCtx;', literalStart);
    expect(literalEnd).toBeGreaterThan(literalStart);
    const objectLiteral = appMain.slice(
      literalStart + 'cachedTradeCtx = '.length,
      literalEnd + '\n  }'.length
    );
    const walletAdapter: {
      mode: 'watch' | 'tonconnect' | null;
      sendTransaction: ((tx: unknown) => Promise<{ boc?: string } | void>) | null;
    } = { mode: null, sendTransaction: null };
    const stub = (): void => undefined;
    const sandbox: Record<string, unknown> = {
      walletAdapter,
      state: {},
      t: (key: string) => key,
      tr: (_ru: string, en: string) => en,
      sortedMarkets: [],
      currentMarket: stub,
      currentMetrics: stub,
      resolveActivePositionRecord: stub,
      resolveSelectedPoolAddress: stub,
      currentNetworkId: () => -239,
      hasLiveStoredKeystore: () => false,
      copyText: () => Promise.resolve(true),
      showToast: stub,
      render: stub,
      invalidateDraft: stub,
      actionDisplayLabel: stub,
      handleActionSelect: stub,
      canUseDevMode: () => false,
      keystoreVault: {},
      walletConnectedChain: () => null,
      runKytScreenedAction: stub,
      fetchAccount: stub,
      nextOpId: () => 1n,
      syncLeafTrackerFromKeystore: stub,
      reconcileKeystoreFromVault: stub,
      openWalletModal: stub,
    };
    const ctx = vm.runInNewContext(`(${objectLiteral})`, sandbox) as {
      walletMode: 'watch' | 'tonconnect' | null;
      walletSendTransaction: ((tx: unknown) => Promise<unknown>) | null;
    };
    expect(ctx.walletMode).toBeNull();
    expect(ctx.walletSendTransaction).toBeNull();

    const sent: Array<{ self: unknown; tx: unknown }> = [];
    walletAdapter.sendTransaction = function (this: unknown, tx: unknown) {
      sent.push({ self: this, tx });
      return Promise.resolve({ boc: 'boc' });
    };
    walletAdapter.mode = 'tonconnect';
    expect(ctx.walletMode).toBe('tonconnect');
    const sendFn = ctx.walletSendTransaction;
    expect(typeof sendFn).toBe('function');
    await sendFn!({ x: 1 });
    expect(sent).toEqual([{ self: walletAdapter, tx: { x: 1 } }]);

    walletAdapter.mode = null;
    walletAdapter.sendTransaction = null;
    expect(ctx.walletMode).toBeNull();
    expect(ctx.walletSendTransaction).toBeNull();

    // settingsCtx uses live getters for the same wallet-binding fields.
    const settingsStart = appMain.indexOf('function settingsCtx');
    const settingsEnd = appMain.indexOf('\nfunction ', settingsStart + 1);
    const settingsFn = appMain.slice(settingsStart, settingsEnd);
    expect(settingsFn).toMatch(
      /get\s+tonConnectReady\(\)\s*\{\s*return walletAdapter\.mode === 'tonconnect';\s*\}/
    );
    expect(settingsFn).toMatch(/get\s+walletMode\(\)\s*\{\s*return walletAdapter\.mode;\s*\}/);
    expect(settingsFn).toMatch(/get\s+walletSendTransaction\(\)\s*\{/);

    // Production wallet popover always exposes PQ signing key link once connected.
    const popoverStart = appMain.indexOf('function buildWalletPopover');
    const popoverEnd = appMain.indexOf('\nfunction ', popoverStart + 1);
    const popoverFn = appMain.slice(popoverStart, popoverEnd);
    expect(popoverStart).toBeGreaterThan(-1);
    expect(popoverFn).toContain('if (!watched) return pop;');
    expect(popoverFn).toContain("'text-toggle wallet-pq-link'");
    expect(popoverFn).toContain("openSettings('pq')");
    expect(popoverFn).not.toContain('canUseDevMode');

    // Locked production invariants: bottom settings button and migration tab
    // still stay behind dev-mode gating.
    const bottomStart = appMain.indexOf('function buildBottomBar');
    const bottomEnd = appMain.indexOf('\nfunction ', bottomStart + 1);
    const bottomFn = appMain.slice(bottomStart, bottomEnd);
    expect(bottomFn.indexOf('if (canUseDevMode())')).toBeGreaterThan(-1);
    expect(bottomFn.indexOf("'bottomSettingsBtn'")).toBeGreaterThan(
      bottomFn.indexOf('if (canUseDevMode())')
    );
    const drawerStart = appMain.indexOf('function buildSettingsDrawer');
    const drawerEnd = appMain.indexOf('\nfunction ', drawerStart + 1);
    const drawerFn = appMain.slice(drawerStart, drawerEnd);
    expect(drawerFn).toContain('const showMigrationTab =');
    expect(drawerFn).toContain('canUseDevMode() ||');
  });
});

describe('App UI, IRM & KYT localization invariants', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');

  it('C-1 Settings Drawer Tabs: appends tab buttons with settings-tab-* ids and tablist/tab roles', () => {
    const appMain = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
    expect(appMain).toContain('tabs.setAttribute(\'role\', \'tablist\')');
    expect(appMain).toContain('settings-tab-');
    expect(appMain).toContain('btn.setAttribute(\'role\', \'tab\')');
    expect(appMain).toContain('tabs.append(btn);');
    expect(appMain).not.toContain('tabs.append(tab)');
  });

  it('A-C1 Quick Yield CTA: links to /trade with action=supply', () => {
    const main = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    const start = main.indexOf('function buildQuickYieldCard(): HTMLElement');
    const end = main.indexOf('function buildModulesSection(): HTMLElement');
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const quickYield = main.slice(start, end);
    expect(quickYield).toContain('/trade?market=${market.marketId}&action=supply${amountParam}');
    expect(quickYield).toContain("action: 'supply'");
    expect(quickYield).not.toContain('action=borrow');
  });

  it('C-C1 Market 2 IRM caps & localized labels: enforces rStarMax=50%, rMax=200%, kU=5, uStarPct=92% and RU labels', () => {
    const params = resolveMarketIrmParams(MARKET_TSTON_TON.marketId);
    expect(params).toMatchObject({
      marketId: 2,
      uStarPct: 92,
      kD: 4,
      kU: 5,
      reserveFactorPct: 5,
      rStarMinAprPct: 0.5,
      rStarMaxAprPct: 50,
      rMinAprPct: 0.1,
      rMaxAprPct: 200,
    });

    // High anchor clamps adaptive r* to the Market 2 cap of 50%.
    const derived = deriveRStarAprPct(
      92,
      1000,
      params.uStarPct,
      params.kD,
      params.kU,
      params.rStarMinAprPct,
      params.rStarMaxAprPct
    );
    expect(derived).toBeLessThanOrEqual(50);
    expect(derived).toBe(50);

    // Borrow APR is clamped to rMax=200%; supply APR keeps reserve factor 5%.
    const rates = computeIrmRates(
      100,
      params.uStarPct,
      params.reserveFactorPct,
      params.rStarMaxAprPct,
      params.kD,
      params.kU,
      params.rMinAprPct,
      params.rMaxAprPct
    );
    expect(rates.borrowAprPct).toBeLessThanOrEqual(200);
    expect(rates.borrowAprPct).toBe(200);
    expect(rates.supplyAprPct).toBeCloseTo(190, 9);

    const fillTexts: string[] = [];
    const ctx = {
      strokeStyle: '',
      fillStyle: '',
      lineWidth: 1,
      lineJoin: 'miter',
      lineCap: 'butt',
      font: '',
      textBaseline: 'alphabetic',
      textAlign: 'start',
      clearRect: () => undefined,
      save: () => undefined,
      restore: () => undefined,
      beginPath: () => undefined,
      moveTo: () => undefined,
      lineTo: () => undefined,
      stroke: () => undefined,
      rect: () => undefined,
      clip: () => undefined,
      arc: () => undefined,
      fill: () => undefined,
      fillRect: () => undefined,
      setLineDash: () => undefined,
      measureText: (text: string) => ({ width: String(text).length * 6 }),
      fillText: (text: string) => {
        fillTexts.push(String(text));
      },
    } as unknown as CanvasRenderingContext2D;

    const drawn = drawIrmChart(ctx, {
      width: 320,
      height: 180,
      utilPct: 92,
      marketId: 2,
      anchorUtilPct: 92,
      anchorBorrowAprPct: 1000,
      labels: { borrow: 'Заём', supply: 'Вклад', kink: 'Излом' },
    });
    expect(drawn.rStarAprPct).toBeLessThanOrEqual(50);
    expect(drawn.borrowAprPct).toBeLessThanOrEqual(200);
    expect(drawn.maxAprPct).toBe(200);
    expect(fillTexts).toEqual(expect.arrayContaining(['Заём', 'Вклад', 'Излом 92%']));
  });

  it('C-H1 RU KYT Helpers: localizes status/disclaimer while English defaults stay unchanged', () => {
    expect(getKytDisplayStatus(null, 'ru').label).toBe('KYT: Не проверено');
    const ruDisclaimer = getKytDisclaimer('ru');
    expect(ruDisclaimer).toMatch(/[А-Яа-яЁё]/);
    expect(ruDisclaimer).not.toBe(KYT_DISCLAIMER);
    expect(ruDisclaimer).toContain('Некастодиальный KYT-шлюз');

    expect(getKytDisplayStatus(null).label).toBe('KYT: Not Screened');
    expect(KYT_STATUS_LABELS).toEqual({
      clear: 'KYT: Clear',
      blocked: 'KYT: Blocked',
      unavailable: 'KYT: Unavailable (Fail-Closed)',
      pending: 'KYT: Not Screened',
    });
    expect(KYT_DISCLAIMER).toContain('Non-custodial KYT gateway');
    expect(KYT_DISCLAIMER).toContain('No vendor API keys');
    expect(getKytDisclaimer()).toBe(KYT_DISCLAIMER);
    expect(getKytDisclaimer('en')).toBe(KYT_DISCLAIMER);
  });

  it('C-L1 Amount Sanitization: strips extra dots/markup and pads leading dot', () => {
    expect(sanitizeAmountInput('12.3.4')).toBe('12.34');
    expect(sanitizeAmountInput('.5')).toBe('0.5');
    expect(sanitizeAmountInput('12.34"><img src=x>')).toBe('12.34');
  });

  it('GRID 1-BIT Exact Shader Restoration: exact wave-grid GLSL, 1-BIT palette and JetBrains Mono atlas font', () => {
    const shaderSrc = fs.readFileSync(path.join(tmaRoot, 'src/asciiShader.ts'), 'utf8');
    expect(shaderSrc).toContain(
      'float g = max(smoothstep(0.88,1.0,abs(sin(p.x*16.0+w1*0.6))), smoothstep(0.88,1.0,abs(sin(p.y*16.0+w2*0.5))));'
    );
    expect(shaderSrc).toContain('sin(p.x*16.0+w1*0.6)');
    expect(shaderSrc).toContain('sin(p.y*16.0+w2*0.5)');
    expect(shaderSrc).toContain(
      'else { bg = vec3(0.02, 0.02, 0.024); lo = vec3(0.40, 0.40, 0.42); hi = vec3(0.96, 0.96, 0.94); }'
    );
    expect(shaderSrc).toContain('vec3(0.40, 0.40, 0.42)');
    expect(shaderSrc).toContain('vec3(0.96, 0.96, 0.94)');
    expect(shaderSrc).toContain('700 28px "JetBrains Mono"');
  });
});

describe('Exchange live APIs, calibrated yields, charts & STON.fi SDK', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');

  const TONAPI_RATES_PREFIX = 'https://tonapi.io/v2/rates?';
  const STONFI_PREFIX = 'https://api.ston.fi/v1/assets/';
  const LLAMA_CURRENT_PREFIX = 'https://coins.llama.fi/prices/current/';
  const TON_MASTER = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
  const USDT_MASTER = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
  const TSTON_MASTER = 'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav';
  const USDT_RAW = '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
  const TSTON_RAW = '0:bdf3fa8098d129b54b4f73b5bac5d1e1fd91eb054169c3916dfc8ccd536d1000';

  function jsonResponse(body: unknown, opts: { ok?: boolean; status?: number } = {}) {
    const ok = opts.ok ?? true;
    return {
      ok,
      status: opts.status ?? (ok ? 200 : 500),
      json: async () => body,
    };
  }

  function makeSeries(count = 10): PoolChartPoint[] {
    return Array.from({ length: count }, (_, i) => ({
      timestampSec: 1_766_260_000 + i * 60,
      tvlUsd: 1_000_000 + i * 10_000,
      netFlowUsd: i === 0 ? 0 : 5_000,
      volumeUsd: 10_000,
      supplyAprPct: 4 + i * 0.1,
      borrowAprPct: 6 + i * 0.2,
      priceUsd: 5 + i * 0.01,
      utilizationPct: 70 + i * 0.5,
    }));
  }

  interface RecordedPathEntry {
    type: string;
    x?: number;
    y?: number;
    cx?: number;
    cy?: number;
    r?: number;
    w?: number;
    h?: number;
  }

  interface RecordingContext {
    ctx: CanvasRenderingContext2D;
    calls: {
      clearRect: Array<{ x: number; y: number; w: number; h: number }>;
      saveCount: number;
      restoreCount: number;
      fillTexts: string[];
      fillRects: Array<{ x: number; y: number; w: number; h: number; fillStyle: string }>;
      strokes: Array<{
        path: RecordedPathEntry[];
        strokeStyle: string;
        lineWidth: number;
        dash: number[];
      }>;
      fills: Array<{ path: RecordedPathEntry[]; fillStyle: string }>;
      arcs: Array<{ x: number; y: number; r: number; fillStyle: string }>;
      lineWidths: number[];
    };
  }

  function createRecordingContext(): RecordingContext {
    const calls = {
      clearRect: [] as Array<{ x: number; y: number; w: number; h: number }>,
      saveCount: 0,
      restoreCount: 0,
      fillTexts: [] as string[],
      fillRects: [] as Array<{ x: number; y: number; w: number; h: number; fillStyle: string }>,
      strokes: [] as Array<{
        path: RecordedPathEntry[];
        strokeStyle: string;
        lineWidth: number;
        dash: number[];
      }>,
      fills: [] as Array<{ path: RecordedPathEntry[]; fillStyle: string }>,
      arcs: [] as Array<{ x: number; y: number; r: number; fillStyle: string }>,
      lineWidths: [] as number[],
    };

    let fillStyle: unknown = '';
    let strokeStyle: unknown = '';
    let lineWidth = 1;
    let lineJoin = 'miter';
    let lineCap = 'butt';
    let font = '';
    let textAlign = 'start';
    let textBaseline = 'alphabetic';
    let currentPath: RecordedPathEntry[] = [];
    let dash: number[] = [];
    const stack: Array<{
      fillStyle: unknown;
      strokeStyle: unknown;
      lineWidth: number;
      lineJoin: string;
      lineCap: string;
      font: string;
      textAlign: string;
      textBaseline: string;
    }> = [];

    const ctx: any = {
      get fillStyle() {
        return fillStyle;
      },
      set fillStyle(value: unknown) {
        fillStyle = value;
      },
      get strokeStyle() {
        return strokeStyle;
      },
      set strokeStyle(value: unknown) {
        strokeStyle = value;
      },
      get lineWidth() {
        return lineWidth;
      },
      set lineWidth(value: number) {
        lineWidth = value;
      },
      get lineJoin() {
        return lineJoin;
      },
      set lineJoin(value: string) {
        lineJoin = value;
      },
      get lineCap() {
        return lineCap;
      },
      set lineCap(value: string) {
        lineCap = value;
      },
      get font() {
        return font;
      },
      set font(value: string) {
        font = value;
      },
      get textAlign() {
        return textAlign;
      },
      set textAlign(value: string) {
        textAlign = value;
      },
      get textBaseline() {
        return textBaseline;
      },
      set textBaseline(value: string) {
        textBaseline = value;
      },
      clearRect: (x: number, y: number, w: number, h: number) => {
        calls.clearRect.push({ x, y, w, h });
      },
      save: () => {
        calls.saveCount += 1;
        stack.push({
          fillStyle,
          strokeStyle,
          lineWidth,
          lineJoin,
          lineCap,
          font,
          textAlign,
          textBaseline,
        });
      },
      restore: () => {
        calls.restoreCount += 1;
        const saved = stack.pop();
        if (saved) {
          fillStyle = saved.fillStyle;
          strokeStyle = saved.strokeStyle;
          lineWidth = saved.lineWidth;
          lineJoin = saved.lineJoin;
          lineCap = saved.lineCap;
          font = saved.font;
          textAlign = saved.textAlign;
          textBaseline = saved.textBaseline;
        }
      },
      setLineDash: (segments: number[]) => {
        dash = Array.isArray(segments) ? segments.slice() : [];
      },
      beginPath: () => {
        currentPath = [];
      },
      closePath: () => undefined,
      moveTo: (x: number, y: number) => {
        currentPath.push({ type: 'move', x, y });
      },
      lineTo: (x: number, y: number) => {
        currentPath.push({ type: 'line', x, y });
      },
      quadraticCurveTo: (cx: number, cy: number, x: number, y: number) => {
        currentPath.push({ type: 'quad', cx, cy, x, y });
      },
      rect: (x: number, y: number, w: number, h: number) => {
        currentPath.push({ type: 'rect', x, y, w, h });
      },
      arc: (x: number, y: number, r: number) => {
        calls.arcs.push({ x, y, r, fillStyle: String(fillStyle) });
        currentPath.push({ type: 'arc', x, y, r });
      },
      fill: () => {
        calls.fills.push({ path: currentPath.slice(), fillStyle: String(fillStyle) });
      },
      stroke: () => {
        calls.strokes.push({
          path: currentPath.slice(),
          strokeStyle: String(strokeStyle),
          lineWidth,
          dash: dash.slice(),
        });
        calls.lineWidths.push(lineWidth);
      },
      fillRect: (x: number, y: number, w: number, h: number) => {
        calls.fillRects.push({ x, y, w, h, fillStyle: String(fillStyle) });
      },
      fillText: (text: unknown) => {
        calls.fillTexts.push(String(text));
      },
      measureText: (text: unknown) => ({ width: String(text).length * 6 }),
    };

    return { ctx: ctx as unknown as CanvasRenderingContext2D, calls };
  }

  interface FakeCanvasDom {
    canvas: any;
    elements: Map<string, any>;
    recording: RecordingContext;
    restore(): void;
  }

  function installFakeCanvasDom(
    canvasId: string,
    extraIds: string[] = []
  ): FakeCanvasDom {
    const recording = createRecordingContext();
    const elements = new Map<string, any>();
    class FakeElement {
      id = '';
      hidden = false;
      textContent = '';
      className = '';
      disabled = false;
      classList = { add: () => undefined, remove: () => undefined };
      append() {
        return undefined;
      }
      replaceChildren() {
        return undefined;
      }
      setAttribute() {
        return undefined;
      }
      addEventListener() {
        return undefined;
      }
      getBoundingClientRect() {
        return {
          width: 400,
          height: 220,
          left: 0,
          top: 0,
          right: 400,
          bottom: 220,
        };
      }
    }
    class FakeCanvasElement extends FakeElement {
      width = 0;
      height = 0;
      getContext() {
        return recording.ctx;
      }
    }
    const canvas = new FakeCanvasElement();
    canvas.id = canvasId;
    elements.set(canvasId, canvas);
    for (const id of extraIds) {
      const node = new FakeElement();
      node.id = id;
      elements.set(id, node);
    }
    const g = globalThis as any;
    const previous = {
      document: g.document,
      window: g.window,
      HTMLCanvasElement: g.HTMLCanvasElement,
      HTMLElement: g.HTMLElement,
      HTMLButtonElement: g.HTMLButtonElement,
      requestAnimationFrame: g.requestAnimationFrame,
      cancelAnimationFrame: g.cancelAnimationFrame,
    };
    g.HTMLElement = FakeElement;
    g.HTMLCanvasElement = FakeCanvasElement;
    g.HTMLButtonElement = class extends FakeElement {};
    g.document = {
      hidden: true,
      getElementById(id: string) {
        return elements.get(id) ?? null;
      },
      querySelector() {
        return null;
      },
      addEventListener() {
        return undefined;
      },
    };
    return {
      canvas,
      elements,
      recording,
      restore() {
        for (const [key, value] of Object.entries(previous)) {
          if (value === undefined) delete g[key];
          else g[key] = value;
        }
      },
    };
  }

  function makeLiveHistory(
    timeframe: LivePriceHistoryResult['timeframe'],
    points: Array<[number, number]>,
    source = 'tonapi'
  ): LivePriceHistoryResult {
    return {
      timeframe,
      source,
      points: points.map(([timestampSec, price]) => ({ timestampSec, price })),
    };
  }

  function makeLiveSnapshot(
    ton: number,
    tston: number,
    usdt: number,
    fetchedAtSec: number
  ): LiveMarketPricesSnapshot {
    const entry = (symbol: string, priceUsd: number) => ({
      symbol,
      priceUsd,
      diff24hPct: null,
      diff7dPct: null,
      diff30dPct: null,
      sources: ['tonapi'],
      updatedAtSec: fetchedAtSec,
    });
    return {
      TON: entry('TON', ton),
      tsTON: entry('tsTON', tston),
      USDT: entry('USDT', usdt),
      tstonPerTon: tston / ton,
      sourcesUsed: ['tonapi'],
      fetchedAtSec,
    } as unknown as LiveMarketPricesSnapshot;
  }

  function makeTradeChartCtx(
    overrides: Record<string, unknown> = {},
    market: any = DEMO_MARKETS[0]!
  ): TradeViewContext {
    const state: any = {
      lang: 'en',
      mode: 'mainnet',
      route: 'trade',
      selectedMarketId: market.marketId,
      chartMetric: 'price',
      chartTimeframe: '7d',
      chartLineStyle: 'line',
      chartLogScale: false,
      chartShowVolume: true,
      chartShowGrid: true,
      chartShowLastLine: true,
      chartShowMa7: false,
      chartShowEma20: false,
      chartViewStart: null,
      chartViewEnd: null,
      chartHoverNormX: null,
      livePrices: null,
      livePriceHistory: {},
      realPoolHistory: {},
      sessionFlowsUsd: {},
      ...overrides,
    };
    const ctx: any = {
      state,
      currentMarket: () => market,
      currentMetrics: (m: any) => computeMarketMetrics(m),
      resolveActivePositionRecord: () => null,
      tr: (_ru: string, en: string) => en,
      t: (key: string) => key,
    };
    return ctx as TradeViewContext;
  }

  function makeLiveSnapshotFetch(calls: string[]): typeof fetch {
    return (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.startsWith(TONAPI_RATES_PREFIX)) {
        return jsonResponse({
          rates: {
            TON: { prices: { USD: '5.00' }, diff_24h: '2.5%' },
            [USDT_MASTER]: { prices: { USD: '1.00' } },
            [TSTON_MASTER]: { prices: { USD: '5.40' }, diff_24h: '3.0%' },
          },
        });
      }
      if (url === `${STONFI_PREFIX}${TON_MASTER}`) {
        return jsonResponse({ asset: { dex_price_usd: '5.10' } });
      }
      if (url === `${STONFI_PREFIX}${TSTON_MASTER}`) {
        return jsonResponse({ asset: { dex_price_usd: '5.50' } });
      }
      if (url.startsWith(LLAMA_CURRENT_PREFIX)) {
        return jsonResponse({
          coins: {
            [`ton:${TON_MASTER}`]: { price: 5.2 },
            [`ton:${TSTON_MASTER}`]: { price: 5.6 },
          },
        });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;
  }

  beforeEach(() => {
    clearLivePricesCache();
  });

  afterEach(() => {
    jest.restoreAllMocks();
    clearLivePricesCache();
  });

  it('livePrices: fetchLiveMarketPrices computes 3-source medians, TonAPI diffs, and tstonPerTon', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.startsWith(TONAPI_RATES_PREFIX)) {
        return jsonResponse({
          rates: {
            TON: {
              prices: { USD: '5.00' },
              diff_24h: '2.5%',
              diff_7d: '-1.2%',
              diff_30d: { USD: '4.5%' },
            },
            [USDT_MASTER]: { prices: { USD: '1.01' }, diff_24h: '-0.1%' },
            [TSTON_MASTER]: { prices: { USD: '5.40' }, diff_24h: '3.0%' },
          },
        });
      }
      if (url === `${STONFI_PREFIX}${TON_MASTER}`) {
        return jsonResponse({ asset: { dex_price_usd: '5.10' } });
      }
      if (url === `${STONFI_PREFIX}${TSTON_MASTER}`) {
        return jsonResponse({ asset: { dex_price_usd: 5.5 } });
      }
      if (url.startsWith(LLAMA_CURRENT_PREFIX)) {
        return jsonResponse({
          coins: {
            [`ton:${TON_MASTER}`]: { price: 5.2 },
            [`ton:${TSTON_MASTER}`]: { price: '5.6' },
          },
        });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const snap = await fetchLiveMarketPrices({ fetchImpl, forceRefresh: true });
    expect(snap).not.toBeNull();
    const s = snap!;
    expect(calls).toHaveLength(4);

    expect(s.TON.symbol).toBe('TON');
    expect(s.TON.priceUsd).toBe(5.1);
    expect(s.TON.sources).toEqual(['tonapi', 'stonfi', 'defillama']);
    expect(s.TON.diff24hPct).toBe(2.5);
    expect(s.TON.diff7dPct).toBe(-1.2);
    expect(s.TON.diff30dPct).toBe(4.5);

    expect(s.tsTON.symbol).toBe('tsTON');
    expect(s.tsTON.priceUsd).toBe(5.5);
    expect(s.tsTON.sources).toEqual(['tonapi', 'stonfi', 'defillama']);
    expect(s.tsTON.diff24hPct).toBe(3.0);
    expect(s.tsTON.diff7dPct).toBeNull();
    expect(s.tsTON.diff30dPct).toBeNull();

    expect(s.USDT.symbol).toBe('USDT');
    expect(s.USDT.priceUsd).toBe(1.01);
    expect(s.USDT.sources).toEqual(['tonapi']);
    expect(s.USDT.diff24hPct).toBe(-0.1);

    expect(s.tstonPerTon).toBeCloseTo(5.5 / 5.1, 10);
    expect(s.sourcesUsed).toEqual(['tonapi', 'stonfi', 'defillama']);
    expect(s.fetchedAtSec).toBeGreaterThan(0);
    expect(s.TON.updatedAtSec).toBe(s.fetchedAtSec);
    expect(s.tsTON.updatedAtSec).toBe(s.fetchedAtSec);
    expect(s.USDT.updatedAtSec).toBe(s.fetchedAtSec);
  });

  it('livePrices: fetchLiveMarketPrices falls back to the USDT peg when TonAPI omits USDT', async () => {
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      if (url.startsWith(TONAPI_RATES_PREFIX)) {
        return jsonResponse({
          rates: {
            TON: { prices: { USD: '5.00' } },
            [TSTON_MASTER]: { prices: { USD: '5.40' } },
          },
        });
      }
      if (url === `${STONFI_PREFIX}${TON_MASTER}`) {
        return jsonResponse({ asset: { dex_price_usd: '5.10' } });
      }
      if (url === `${STONFI_PREFIX}${TSTON_MASTER}`) {
        return jsonResponse({ asset: { dex_price_usd: '5.50' } });
      }
      if (url.startsWith(LLAMA_CURRENT_PREFIX)) {
        return jsonResponse({
          coins: {
            [`ton:${TON_MASTER}`]: { price: 5.2 },
            [`ton:${TSTON_MASTER}`]: { price: 5.6 },
          },
        });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const snap = await fetchLiveMarketPrices({ fetchImpl, forceRefresh: true });
    expect(snap).not.toBeNull();
    expect(snap!.USDT).toMatchObject({
      symbol: 'USDT',
      priceUsd: 1.0,
      diff24hPct: null,
      diff7dPct: null,
      diff30dPct: null,
      sources: ['peg-fallback'],
    });
    expect(snap!.TON.priceUsd).toBe(5.1);
    expect(snap!.tsTON.priceUsd).toBe(5.5);
    expect(snap!.sourcesUsed).toEqual(['tonapi', 'stonfi', 'defillama', 'peg-fallback']);
  });

  it('livePrices: snapshot TTL cache hit, forceRefresh bypass, expiry and clearLivePricesCache', async () => {
    const calls: string[] = [];
    const fetchImpl = makeLiveSnapshotFetch(calls);
    const nowSpy = jest.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
    try {
      const first = await fetchLiveMarketPrices({ fetchImpl });
      expect(first).not.toBeNull();
      expect(calls).toHaveLength(4);
      expect(getCachedLivePrices()).toBe(first);

      const second = await fetchLiveMarketPrices({ fetchImpl });
      expect(second).toBe(first);
      expect(calls).toHaveLength(4);

      const forced = await fetchLiveMarketPrices({ fetchImpl, forceRefresh: true });
      expect(forced).not.toBeNull();
      expect(forced).not.toBe(first);
      expect(calls).toHaveLength(8);

      nowSpy.mockReturnValue(1_700_000_000_000 + 25_001);
      const expired = await fetchLiveMarketPrices({ fetchImpl });
      expect(expired).not.toBeNull();
      expect(expired).not.toBe(forced);
      expect(calls).toHaveLength(12);

      clearLivePricesCache();
      expect(getCachedLivePrices()).toBeNull();
      const afterClear = await fetchLiveMarketPrices({ fetchImpl });
      expect(afterClear).not.toBeNull();
      expect(calls).toHaveLength(16);
    } finally {
      nowSpy.mockRestore();
    }
  });

  const GRANULAR_TIMEFRAMES = [
    { tf: '1m', durationSec: 3600, buckets: 60 },
    { tf: '15m', durationSec: 16 * 3600, buckets: 64 },
    { tf: '1h', durationSec: 3_600, buckets: 48 },
    { tf: '1d', durationSec: 86_400, buckets: 60 },
    { tf: '1w', durationSec: 7 * 86_400, buckets: 52 },
    { tf: '1M', durationSec: 30 * 86_400, buckets: 24 },
    { tf: '1y', durationSec: 365 * 86_400, buckets: 60 },
  ] as const;

  const INDEXER_ORIGIN = 'https://indexer.tinta.test';

  function indexerOhlcvResponse(
    points: Array<{
      timestampSec: number | string;
      open?: number | string;
      high?: number | string;
      low?: number | string;
      price: number | string;
      volumeUsd?: number | string;
    }>
  ) {
    return { points };
  }

  it('livePrices: maps canonical markets 0..2 and swap pairs 0..4 to self-hosted indexer OHLCV URLs', async () => {
    for (let marketId = 0; marketId < 3; marketId += 1) {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (!url.includes(`/api/v1/ohlcv/${marketId}`)) {
          throw new Error(`unexpected non-indexer chart URL: ${url}`);
        }
        return jsonResponse(
          indexerOhlcvResponse([
            { timestampSec: 1_766_260_000, open: 0.7, high: 0.8, low: 0.6, price: 0.75, volumeUsd: 100 },
            { timestampSec: 1_766_260_060, open: 0.75, high: 0.85, low: 0.7, price: 0.8, volumeUsd: 120 },
          ])
        );
      }) as unknown as typeof fetch;

      const result = await fetchLivePairPriceHistory(marketId, '1h', {
        fetchImpl,
        forceRefresh: true,
        indexerBaseUrl: `${INDEXER_ORIGIN}/`,
      });
      expect(result).not.toBeNull();
      expect(result!.source).toBe('indexer');
      expect(result!.timeframe).toBe('1h');
      expect(result!.points.map((p) => p.price)).toEqual([0.75, 0.8]);
      expect(result!.points.map((p) => p.open)).toEqual([0.7, 0.75]);
      expect(result!.points.map((p) => p.high)).toEqual([0.8, 0.85]);
      expect(result!.points.map((p) => p.low)).toEqual([0.6, 0.7]);
      expect(result!.points.map((p) => p.volumeUsd)).toEqual([100, 120]);
      expect(calls).toHaveLength(1);
      expect(calls[0]).toBe(`${INDEXER_ORIGIN}/api/v1/ohlcv/${marketId}?tf=1m&limit=60`);
      expect(calls[0]).not.toContain('llama');
    }

    const sameOriginCalls: string[] = [];
    const sameOriginFetch = (async (input: unknown) => {
      sameOriginCalls.push(String(input));
      return jsonResponse(
        indexerOhlcvResponse([{ timestampSec: 1_766_260_000, price: 1.5 }])
      );
    }) as unknown as typeof fetch;
    clearLivePricesCache();
    const sameOrigin = await fetchLivePairPriceHistory(0, '7d', {
      fetchImpl: sameOriginFetch,
      forceRefresh: true,
    });
    expect(sameOrigin).not.toBeNull();
    expect(sameOriginCalls).toEqual(['/api/v1/ohlcv/0?tf=1h&limit=168']);

    const swapPairs: Array<[string, number]> = [
      ['GRAM/USDT', 0],
      ['tsTON/USDT', 1],
      ['tsTON/GRAM', 2],
      ['STON/USDT', 3],
      ['STON/GRAM', 4],
    ];
    for (const [pairId, poolId] of swapPairs) {
      clearLivePricesCache();
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse(
          indexerOhlcvResponse([
            { timestampSec: 1_766_260_000, open: 0.7, high: 0.8, low: 0.6, price: 0.75, volumeUsd: 100 },
            { timestampSec: 1_766_260_060, open: 0.75, high: 0.85, low: 0.7, price: 0.8, volumeUsd: 120 },
          ])
        );
      }) as unknown as typeof fetch;
      const result = await fetchSwapPairPriceHistory(pairId, '7d', {
        fetchImpl,
        forceRefresh: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(result).not.toBeNull();
      expect(calls).toHaveLength(1);
      expect(calls[0]).toBe(`${INDEXER_ORIGIN}/api/v1/ohlcv/${poolId}?tf=1h&limit=168`);
    }
  });

  it('livePrices: maps every timeframe to self-hosted indexer tf and limit', async () => {
    const cases: Array<[PriceTimeframe, string, string]> = [
      ['1m', '1m', '60'],
      ['5m', '5m', '60'],
      ['15m', '15m', '64'],
      ['30m', '30m', '64'],
      ['1h', '1m', '60'],
      ['4h', '5m', '48'],
      ['24h', '15m', '96'],
      ['1d', '15m', '96'],
      ['7d', '1h', '168'],
      ['1w', '1h', '168'],
      ['30d', '4h', '180'],
      ['1M', '4h', '180'],
      ['90d', '1d', '90'],
      ['1y', '1d', '365'],
    ];
    for (const [tf, expectedTf, limit] of cases) {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse(
          indexerOhlcvResponse([
            { timestampSec: 1_766_260_000, open: 1, high: 2, low: 0.5, price: 1.5, volumeUsd: 10 },
          ])
        );
      }) as unknown as typeof fetch;
      const result = await fetchLivePairPriceHistory(0, tf, {
        fetchImpl,
        forceRefresh: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(result).not.toBeNull();
      expect(result!.timeframe).toBe(tf);
      expect(result!.source).toBe('indexer');
      expect(calls).toHaveLength(1);
      expect(calls[0]).toBe(`${INDEXER_ORIGIN}/api/v1/ohlcv/0?tf=${expectedTf}&limit=${limit}`);
    }
  });

  it('livePrices: parses indexer OHLCV points, sorts ascending, dedupes and drops invalid rows', async () => {
    const fetchImpl = (async () =>
      jsonResponse(
        indexerOhlcvResponse([
          { timestampSec: '1766260200', open: '5.4', high: '5.5', low: '5.3', price: '5.45', volumeUsd: '100' },
          { timestampSec: 1766260000, open: 5.1, high: 5.2, low: 5.0, price: 5.15, volumeUsd: 50 },
          { timestampSec: 1766260000, open: 5.11, high: 5.21, low: 5.01, price: 5.16, volumeUsd: 55 },
          { timestampSec: 1766260100, open: 'bad', high: 5.3, low: 5.2, price: '0', volumeUsd: 10 },
          { timestampSec: 1766260150, open: 1, high: 5, low: 0.5, price: '0', volumeUsd: 3 },
          { timestampSec: 1766260300, open: 5.5, high: 5.6, low: 5.4, price: 5.55, volumeUsd: 0 },
          { timestampSec: 1766260250, open: 5.45, high: 5.55, low: 5.35, price: 5.55 },
        ])
      )) as unknown as typeof fetch;
    const result = await fetchLivePairPriceHistory(2, '1h', {
      fetchImpl,
      forceRefresh: true,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(result).not.toBeNull();
    expect(result!.source).toBe('indexer');
    expect(result!.points.map((p) => p.timestampSec)).toEqual([
      1766260000,
      1766260200,
      1766260250,
      1766260300,
    ]);
    expect(result!.points.map((p) => p.price)).toEqual([5.16, 5.45, 5.55, 5.55]);
    expect(result!.points[0]).toMatchObject({
      open: 5.11,
      high: 5.21,
      low: 5.01,
      volumeUsd: 55,
    });
    expect(result!.points[1]).toMatchObject({
      open: 5.4,
      high: 5.5,
      low: 5.3,
      volumeUsd: 100,
    });
    expect(result!.points[2]!.open).toBe(5.45);
    expect(result!.points[2]!.volumeUsd).toBeUndefined();
    expect(result!.points[3]!.volumeUsd).toBe(0);
  });

  it('livePrices: 5-minute cache and in-flight dedupe reuse Market 7d history for Trade 7D', async () => {
    const startMs = 1_700_000_000_000;
    const nowSpy = jest.spyOn(Date, 'now').mockReturnValue(startMs);
    try {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse(
          indexerOhlcvResponse([
            { timestampSec: 1_766_260_000, open: 5, high: 5.2, low: 4.9, price: 5.1, volumeUsd: 10 },
            { timestampSec: 1_766_263_600, open: 5.1, high: 5.3, low: 5.0, price: 5.2, volumeUsd: 12 },
          ])
        );
      }) as unknown as typeof fetch;

      const sparkline = await fetchLivePairPriceHistory(1, '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      const trade = await fetchLivePairPriceHistory(1, '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(sparkline).not.toBeNull();
      expect(trade).toBe(sparkline);
      expect(calls).toHaveLength(1);

      nowSpy.mockReturnValue(startMs + 5 * 60_000 - 1);
      const beforeExpiry = await fetchLivePairPriceHistory(1, '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(beforeExpiry).toBe(sparkline);
      expect(calls).toHaveLength(1);

      nowSpy.mockReturnValue(startMs + 5 * 60_000);
      const afterExpiry = await fetchLivePairPriceHistory(1, '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(afterExpiry).not.toBe(sparkline);
      expect(calls).toHaveLength(2);
    } finally {
      nowSpy.mockRestore();
    }

    clearLivePricesCache();
    const dedupeCalls: string[] = [];
    let resolveFetch!: (value: unknown) => void;
    const pending = new Promise<unknown>((resolve) => {
      resolveFetch = resolve;
    });
    const slowFetch = (async (input: unknown) => {
      dedupeCalls.push(String(input));
      return pending;
    }) as unknown as typeof fetch;
    const first = fetchLivePairPriceHistory(2, '7d', {
      fetchImpl: slowFetch,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    const second = fetchLivePairPriceHistory(2, '7d', {
      fetchImpl: slowFetch,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(dedupeCalls).toHaveLength(1);
    resolveFetch(
      jsonResponse(
        indexerOhlcvResponse([
          { timestampSec: 1_766_260_000, open: 1.19, high: 1.2, low: 1.18, price: 1.195, volumeUsd: 10 },
          { timestampSec: 1_766_263_600, open: 1.195, high: 1.21, low: 1.19, price: 1.2, volumeUsd: 11 },
        ])
      )
    );
    const [a, b] = await Promise.all([first, second]);
    expect(a).not.toBeNull();
    expect(b).toBe(a);
    expect(a!.source).toBe('indexer');
    expect(dedupeCalls).toHaveLength(1);
  });

  it('livePrices: fails cleanly once on HTTP errors and throwOnError propagates them', async () => {
    let attempts = 0;
    const rateLimitedFetch = (async () => {
      attempts += 1;
      return jsonResponse({}, { ok: false, status: 429 });
    }) as unknown as typeof fetch;
    await expect(
      fetchLivePairPriceHistory(0, '1h', {
        fetchImpl: rateLimitedFetch,
        forceRefresh: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).resolves.toBeNull();
    expect(attempts).toBe(1);

    clearLivePricesCache();
    let persistentAttempts = 0;
    const persistentFetch = (async () => {
      persistentAttempts += 1;
      return jsonResponse({}, { ok: false, status: 429 });
    }) as unknown as typeof fetch;
    await expect(
      fetchLivePairPriceHistory(0, '1h', {
        fetchImpl: persistentFetch,
        forceRefresh: true,
        throwOnError: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).rejects.toThrow(/HTTP 429/);
    expect(persistentAttempts).toBe(1);

    clearLivePricesCache();
    let serverErrorAttempts = 0;
    const serverErrorFetch = (async () => {
      serverErrorAttempts += 1;
      return jsonResponse({}, { ok: false, status: 500 });
    }) as unknown as typeof fetch;
    await expect(
      fetchLivePairPriceHistory(0, '1h', {
        fetchImpl: serverErrorFetch,
        forceRefresh: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).resolves.toBeNull();
    expect(serverErrorAttempts).toBe(1);
  });

  it('livePrices: unsupported market ids and invalid timeframes return null without network calls', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      calls.push(String(input));
      return jsonResponse(
        indexerOhlcvResponse([{ timestampSec: 1_766_260_000, price: 1.5 }])
      );
    }) as unknown as typeof fetch;
    const badTimeframes = ['2h', '2m', '', '__proto__', 'constructor'];
    for (const tf of badTimeframes) {
      await expect(
        fetchLivePairPriceHistory(0, tf as any, {
          fetchImpl,
          forceRefresh: true,
          indexerBaseUrl: INDEXER_ORIGIN,
        })
      ).resolves.toBeNull();
    }
    for (const marketId of [-1, 3, 4, 5, 6, 99, 1.5, Number.NaN]) {
      await expect(
        fetchLivePairPriceHistory(marketId as any, '1h', {
          fetchImpl,
          forceRefresh: true,
          indexerBaseUrl: INDEXER_ORIGIN,
        })
      ).resolves.toBeNull();
    }
    expect(calls).toHaveLength(0);
  });

  it('livePrices: tsTON/STON cross-rate fetches pools 2+4, falls back to 1+3, carries sparse closes and caches', async () => {
    const requested: string[] = [];
    const poolBodies: Record<number, unknown> = {
      2: indexerOhlcvResponse([
        { timestampSec: 1_766_260_000, open: 2, high: 2.4, low: 1.9, price: 2.2, volumeUsd: 50 },
      ]),
      4: indexerOhlcvResponse([
        { timestampSec: 1_766_260_000, open: 0.4, high: 0.44, low: 0.38, price: 0.42, volumeUsd: 30 },
      ]),
      1: indexerOhlcvResponse([
        { timestampSec: 1_766_260_000, open: 1.6, high: 1.7, low: 1.5, price: 1.65, volumeUsd: 10 },
        { timestampSec: 1_766_263_600, open: 1.65, high: 1.75, low: 1.6, price: 1.7, volumeUsd: 11 },
      ]),
      3: indexerOhlcvResponse([
        { timestampSec: 1_766_260_000, open: 0.5, high: 0.52, low: 0.48, price: 0.51, volumeUsd: 5 },
        { timestampSec: 1_766_263_600, open: 0.51, high: 0.53, low: 0.49, price: 0.5, volumeUsd: 6 },
      ]),
    };
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      requested.push(url);
      for (const poolId of [1, 2, 3, 4]) {
        if (url.includes(`/api/v1/ohlcv/${poolId}?`)) return jsonResponse(poolBodies[poolId]);
      }
      throw new Error(`unexpected URL ${url}`);
    }) as unknown as typeof fetch;
    clearLivePricesCache();
    const cross = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
      fetchImpl,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(requested).toEqual([
      `${INDEXER_ORIGIN}/api/v1/ohlcv/2?tf=1h&limit=168`,
      `${INDEXER_ORIGIN}/api/v1/ohlcv/4?tf=1h&limit=168`,
      `${INDEXER_ORIGIN}/api/v1/ohlcv/1?tf=1h&limit=168`,
      `${INDEXER_ORIGIN}/api/v1/ohlcv/3?tf=1h&limit=168`,
    ]);
    expect(cross).not.toBeNull();
    expect(cross!.source).toBe('indexer');
    expect(cross!.points).toHaveLength(2);
    expect(cross!.points[0].price).toBeCloseTo(1.65 / 0.51, 12);
    expect(cross!.points[1].price).toBeCloseTo(1.7 / 0.5, 12);
    expect(cross!.points.every((point) => point.volumeUsd === 0)).toBe(true);
    expect(
      await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).toBe(cross);
    expect(requested).toHaveLength(4);
  });

  it('livePrices: swap and market cache keys stay decoupled even for shared pool ids', async () => {
    const calls: string[] = [];
    let counter = 0;
    const fetchImpl = (async (input: unknown) => {
      calls.push(String(input));
      counter += 1;
      return jsonResponse(
        indexerOhlcvResponse([
          {
            timestampSec: 1_766_260_000,
            open: counter,
            high: counter + 0.2,
            low: counter - 0.2,
            price: counter + 0.1,
            volumeUsd: 10,
          },
          {
            timestampSec: 1_766_263_600,
            open: counter,
            high: counter + 0.3,
            low: counter - 0.1,
            price: counter + 0.2,
            volumeUsd: 12,
          },
        ])
      );
    }) as unknown as typeof fetch;

    const market = await fetchLivePairPriceHistory(0, '7d', {
      fetchImpl,
      forceRefresh: true,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    const swap = await fetchSwapPairPriceHistory('GRAM/USDT', '7d', {
      fetchImpl,
      forceRefresh: true,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(market).not.toBeNull();
    expect(swap).not.toBeNull();
    expect(swap).not.toBe(market);
    expect(calls).toHaveLength(2);
    expect(calls[0]).toBe(`${INDEXER_ORIGIN}/api/v1/ohlcv/0?tf=1h&limit=168`);
    expect(calls[1]).toBe(`${INDEXER_ORIGIN}/api/v1/ohlcv/0?tf=1h&limit=168`);

    const swapAgain = await fetchSwapPairPriceHistory('GRAM/USDT', '7d', {
      fetchImpl,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    const marketAgain = await fetchLivePairPriceHistory(0, '7d', {
      fetchImpl,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(swapAgain).toBe(swap);
    expect(marketAgain).toBe(market);
    expect(calls).toHaveLength(2);
  });

  it('tradeView: priceSeriesFromHistory carries indexer OHLC and volume fields', () => {
    const history: LivePriceHistoryResult = {
      timeframe: '1h',
      source: 'indexer',
      points: [
        {
          timestampSec: 1_766_260_000,
          price: 5.5,
          open: 5.1,
          high: 5.6,
          low: 5.0,
          volumeUsd: 123,
        },
      ],
    };
    const series = priceSeriesFromHistory(history);
    expect(series).toHaveLength(1);
    expect(series[0]).toMatchObject({
      priceUsd: 5.5,
      openUsd: 5.1,
      highUsd: 5.6,
      lowUsd: 5.0,
      volumeUsd: 123,
    });
  });

  it('poolChart: renders real OHLC candles, hollow candles and bars with graceful fallback', () => {
    const series: PoolChartPoint[] = [
      {
        timestampSec: 1_766_260_000,
        tvlUsd: 0,
        netFlowUsd: 0,
        volumeUsd: 100,
        supplyAprPct: 0,
        borrowAprPct: 0,
        priceUsd: 5.5,
        utilizationPct: 0,
        openUsd: 5.0,
        highUsd: 6.0,
        lowUsd: 4.5,
      },
      {
        timestampSec: 1_766_260_060,
        tvlUsd: 0,
        netFlowUsd: 0,
        volumeUsd: 120,
        supplyAprPct: 0,
        borrowAprPct: 0,
        priceUsd: 5.2,
        utilizationPct: 0,
        openUsd: 5.7,
        highUsd: 5.8,
        lowUsd: 5.1,
      },
    ];
    const options: PoolChartDrawOptions = {
      width: 320,
      height: 180,
      series,
      metric: 'price',
      timeframe: '1h',
      lang: 'en',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };

    const candleRec = createRecordingContext();
    const candleResult = drawPoolChart(candleRec.ctx, { ...options, lineStyle: 'candles' });
    expect(candleResult.latest).toBe(series[1]);
    expect(candleResult.maxVal).toBe(5.5);
    expect(candleResult.minVal).toBe(5.2);
    const bodies = candleRec.calls.fillRects.filter((r) => r.w > 0 && r.h > 0);
    expect(bodies).toHaveLength(2);
    expect(bodies.map((b) => b.fillStyle)).toEqual(['#5fd4a2', '#d98791']);
    const plot = candleResult.plot;
    for (const stroke of candleRec.calls.strokes) {
      for (const entry of stroke.path) {
        for (const value of Object.values(entry)) {
          if (typeof value === 'number') expect(Number.isFinite(value)).toBe(true);
        }
      }
    }
    for (const body of bodies) {
      expect(body.y).toBeGreaterThanOrEqual(plot.mainTop);
      expect(body.y + body.h).toBeLessThanOrEqual(plot.mainBottom + 0.001);
    }
    const wicks = candleRec.calls.strokes.filter((s) => s.path.length === 2);
    expect(wicks.length).toBeGreaterThanOrEqual(2);
    expect(Number(wicks[0]!.path[0]!.y)).toBeGreaterThan(plot.mainTop);
    expect(Number(wicks[0]!.path[1]!.y)).toBeLessThan(plot.mainBottom);

    const hollowRec = createRecordingContext();
    drawPoolChart(hollowRec.ctx, { ...options, lineStyle: 'hollow' });
    const hollowBodies = hollowRec.calls.fillRects.filter((r) => r.w > 0 && r.h > 0);
    expect(hollowBodies).toHaveLength(1);
    expect(hollowBodies[0]!.fillStyle).toBe('#d98791');
    expect(hollowRec.calls.strokes.some((s) => s.path.some((p) => p.type === 'rect'))).toBe(
      true
    );

    const barsRec = createRecordingContext();
    drawPoolChart(barsRec.ctx, { ...options, lineStyle: 'bars' });
    expect(barsRec.calls.fillRects).toHaveLength(0);
    const barStrokes = barsRec.calls.strokes.filter((s) => s.path.length === 6);
    expect(barStrokes.length).toBeGreaterThanOrEqual(2);
    expect(barStrokes[0]!.path.filter((p) => p.type === 'move')).toHaveLength(3);
    expect(barStrokes[0]!.path.filter((p) => p.type === 'line')).toHaveLength(3);

    const noOhlc: PoolChartPoint[] = series.map((point) => ({
      timestampSec: point.timestampSec,
      tvlUsd: point.tvlUsd,
      netFlowUsd: point.netFlowUsd,
      volumeUsd: point.volumeUsd,
      supplyAprPct: point.supplyAprPct,
      borrowAprPct: point.borrowAprPct,
      priceUsd: point.priceUsd,
      utilizationPct: point.utilizationPct,
    }));
    const fallbackRec = createRecordingContext();
    drawPoolChart(fallbackRec.ctx, { ...options, series: noOhlc, lineStyle: 'candles' });
    expect(fallbackRec.calls.fillRects).toHaveLength(0);
    expect(fallbackRec.calls.strokes).toHaveLength(1);
    expect(fallbackRec.calls.strokes[0]!.strokeStyle).toBe('#f5f5f6');
    expect(fallbackRec.calls.strokes[0]!.lineWidth).toBe(2);
  });

  it('onchainHistory: decodes user actions, maps jetton symbols, skips oracle/system events and links to explorer', async () => {
    const market = {
      colSymbol: 'GRAM',
      loanSymbol: 'USDT',
      colJettonMaster: '0:aaaa',
      loanJettonMaster: '0:bbbb',
    };
    const raw = {
      events: [
        {
          event_id: '1'.repeat(64),
          timestamp: 100,
          actions: [
            {
              type: 'SmartContractExec',
              status: 'ok',
              SmartContractExec: { operation: '0xae200001' },
              base_transactions: ['a'.repeat(64)],
            },
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: { amount: '200000000', jetton: { address: '0:bbbb', decimals: 9, symbol: 'UKN' } },
            },
          ],
        },
        {
          event_id: '2'.repeat(64),
          timestamp: 200,
          actions: [
            {
              type: 'SmartContractExec',
              status: 'ok',
              SmartContractExec: { operation: '0xae300006' },
              base_transactions: ['b'.repeat(64)],
            },
          ],
        },
        {
          event_id: '3'.repeat(64),
          timestamp: 300,
          actions: [
            {
              type: 'SmartContractExec',
              status: 'ok',
              SmartContractExec: { operation: '0xae200002' },
              base_transactions: ['c'.repeat(64)],
            },
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: { amount: '50000000', jetton: { address: '0:aaaa', decimals: 9, symbol: 'UKN' } },
            },
          ],
        },
      ],
    };
    const entries = parseTonApiHistoryEvents(raw, market, 'testnet');
    expect(entries.map((e) => e.actionLabel)).toEqual(['Deposit collateral', 'Supply']);
    expect(entries[0]!.amountText).toBe('0.05 GRAM');
    expect(entries[1]!.amountText).toBe('0.2 USDT');
    expect(entries[0]!.explorerUrl).toBe(`https://testnet.tonviewer.com/transaction/${'c'.repeat(64)}`);
    expect(tonviewerTxUrl('mainnet', 'd'.repeat(64))).toBe(`https://tonviewer.com/transaction/${'d'.repeat(64)}`);
    expect(onchainMarketEventsUrl('testnet', '0:abc', 12)).toBe(
      'https://testnet.tonapi.io/v2/accounts/0%3Aabc/events?limit=12'
    );

    const fetchImpl = (async () => jsonResponse(raw)) as unknown as typeof fetch;
    const res = await fetchTonApiMarketHistory({
      network: 'testnet',
      poolAddress: '0:abc',
      market,
      fetchImpl,
    });
    expect(res).toHaveLength(2);
    expect(res![0]!.actionLabel).toBe('Deposit collateral');
  });

  it('livePrices: fetchWalletTokenBalances parses TON + USDT/tsTON jettons with correct decimals', async () => {
    const address = `0:${'a'.repeat(64)}`;
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.endsWith('/jettons')) {
        return jsonResponse({
          balances: [
            { balance: '1250000', jetton: { address: USDT_RAW, decimals: 6 } },
            { balance: '3000000000', jetton: { address: TSTON_RAW, decimals: 9 } },
          ],
        });
      }
      if (url.includes('/v2/accounts/')) {
        return jsonResponse({ balance: '2500000000' });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const balances = await fetchWalletTokenBalances(address, { fetchImpl, forceRefresh: true });
    expect(balances).toEqual({
      address,
      ton: 2.5,
      usdt: 1.25,
      tston: 3,
      source: 'tonapi',
      fetchedAtSec: expect.any(Number),
    });
    expect(calls).toHaveLength(2);
    expect(calls.some((u) => u.includes(encodeURIComponent(address)))).toBe(true);
    expect(calls.every((u) => u.startsWith('https://tonapi.io/v2/accounts/'))).toBe(true);
  });

  it('livePrices: fetchWalletTokenBalances uses testnet.tonapi.io and testnet jetton masters from options/telemetry', async () => {
    const address = `0:${'d'.repeat(64)}`;
    const testUsdtMaster = new Address(0, Buffer.from('e1'.repeat(32), 'hex'));
    const testTstonMasterRaw = `0:${'e2'.repeat(32)}`;
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.endsWith('/jettons')) {
        return jsonResponse({
          balances: [
            // Mainnet master must not match on Testnet.
            { balance: '999000000', jetton: { address: USDT_RAW, decimals: 6 } },
            {
              balance: '2500000',
              jetton: { address: testUsdtMaster.toString(), decimals: 6 },
            },
            {
              balance: '3000000000',
              jetton: { address: testTstonMasterRaw, decimals: 9 },
            },
          ],
        });
      }
      if (url.includes('/v2/accounts/')) {
        return jsonResponse({ balance: '5000000000' });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const balances = await fetchWalletTokenBalances(address, {
      fetchImpl,
      forceRefresh: true,
      network: 'testnet',
      usdtMaster: testUsdtMaster.toRawString(),
      tstonMaster: testTstonMasterRaw,
    });
    expect(balances).toMatchObject({
      address,
      ton: 5,
      usdt: 2.5,
      tston: 3,
    });
    expect(calls).toHaveLength(2);
    expect(calls.every((u) => u.startsWith('https://testnet.tonapi.io/v2/accounts/'))).toBe(true);

    const extracted = resolveWalletJettonMasters([
      {
        colSymbol: 'tsTON',
        loanSymbol: 'USDT',
        colJettonMaster: testTstonMasterRaw,
        loanJettonMaster: testUsdtMaster.toRawString(),
      },
    ]);
    expect(extracted).toEqual({
      usdtMaster: testUsdtMaster.toRawString(),
      tstonMaster: testTstonMasterRaw,
    });
    expect(resolveWalletJettonMasters(DEMO_MARKETS)).toEqual({
      usdtMaster: DEMO_MARKETS[0]!.loanJettonMaster,
      tstonMaster: DEMO_MARKETS[1]!.colJettonMaster,
    });
    expect(resolveWalletJettonMasters(null)).toEqual({ usdtMaster: null, tstonMaster: null });
  });

  it('livePrices: fetchWalletTokenBalances falls back to zero jettons when jettons request fails', async () => {
    const address = `0:${'b'.repeat(64)}`;
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      if (url.endsWith('/jettons')) {
        return jsonResponse({}, { ok: false, status: 503 });
      }
      if (url.includes('/v2/accounts/')) {
        return jsonResponse({ balance: '4000000000' });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const balances = await fetchWalletTokenBalances(address, { fetchImpl, forceRefresh: true });
    expect(balances).toMatchObject({
      address,
      ton: 4,
      usdt: 0,
      tston: 0,
      source: 'tonapi',
    });
  });

  it('livePrices: fetchWalletTokenBalances rejects invalid addresses without issuing fetches', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      calls.push(String(input));
      return jsonResponse({});
    }) as unknown as typeof fetch;

    const badAddresses: unknown[] = [
      '',
      '   ',
      'bad address!',
      'javascript:alert(1)',
      'x'.repeat(129),
      null,
      undefined,
      42,
    ];
    for (const bad of badAddresses) {
      await expect(
        fetchWalletTokenBalances(bad as any, { fetchImpl, forceRefresh: true })
      ).resolves.toBeNull();
    }
    expect(calls).toHaveLength(0);
  });

  it('livePrices: fetchWalletTokenBalances caches results for 20 seconds', async () => {
    const address = `0:${'c'.repeat(64)}`;
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.endsWith('/jettons')) {
        return jsonResponse({
          balances: [
            { balance: '1000000', jetton: { address: USDT_RAW, decimals: 6 } },
            { balance: '2000000000', jetton: { address: TSTON_RAW, decimals: 9 } },
          ],
        });
      }
      if (url.includes('/v2/accounts/')) {
        return jsonResponse({ balance: '3000000000' });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const nowSpy = jest.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
    try {
      const first = await fetchWalletTokenBalances(address, { fetchImpl });
      expect(first).toMatchObject({ ton: 3, usdt: 1, tston: 2 });
      expect(calls).toHaveLength(2);

      const cached = await fetchWalletTokenBalances(address, { fetchImpl });
      expect(cached).toBe(first);
      expect(calls).toHaveLength(2);

      nowSpy.mockReturnValue(1_700_000_000_000 + 19_999);
      const stillCached = await fetchWalletTokenBalances(address, { fetchImpl });
      expect(stillCached).toBe(first);
      expect(calls).toHaveLength(2);

      nowSpy.mockReturnValue(1_700_000_000_000 + 20_000);
      const expired = await fetchWalletTokenBalances(address, { fetchImpl });
      expect(expired).not.toBe(first);
      expect(expired).toMatchObject({ ton: 3, usdt: 1, tston: 2 });
      expect(expired!.fetchedAtSec).toBe(first!.fetchedAtSec + 20);
      expect(calls).toHaveLength(4);
    } finally {
      nowSpy.mockRestore();
    }
  });

  it('apiClient: DEFAULT_MARKET_RSTAR_APR_PCT calibrates market 0/1/2 fallback yields', () => {
    expect(DEFAULT_MARKET_RSTAR_APR_PCT).toEqual({ 0: 6.0, 1: 5.5, 2: 10.7 });
    const fallbackMarkets = DEMO_MARKETS.map((market) => {
      const copy = { ...market };
      delete copy.supplyAprPct;
      delete copy.borrowAprPct;
      return copy;
    });
    const expected = [
      { supply: 3.6326, borrow: 5.433 },
      { supply: 3.111, borrow: 4.7711 },
      { supply: 8.8984, borrow: 10.475 },
    ];
    for (let i = 0; i < expected.length; i++) {
      const metrics = computeMarketMetrics(fallbackMarkets[i]!);
      expect(metrics.supplyAprPct).toBeCloseTo(expected[i]!.supply, 3);
      expect(metrics.borrowAprPct).toBeCloseTo(expected[i]!.borrow, 3);
    }

    for (const market of DEMO_MARKETS) {
      expect(market.supplyAprPct).toBeUndefined();
      expect(market.borrowAprPct).toBeUndefined();
    }
    const explicit = computeMarketMetrics(DEMO_MARKETS[0]!);
    expect(explicit.supplyAprPct).toBeCloseTo(expected[0]!.supply, 3);
    expect(explicit.borrowAprPct).toBeCloseTo(expected[0]!.borrow, 3);
    const market2 = computeMarketMetrics(DEMO_MARKETS[2]!);
    expect(market2.oraclePairPrice).toBeCloseTo(1.19, 2);
  });

  it('apiClient: preserves DEFAULT_ORACLE_PRICES[0].col = 5.0 fallback metrics', () => {
    const withoutOracleFields = {
      ...DEMO_MARKETS[0]!,
      oraclePriceUsd: undefined,
      pairPrice: undefined,
    };
    const metrics = computeMarketMetrics(withoutOracleFields);
    expect(metrics.oracleColPriceUsd).toBe(5.0);
    expect(metrics.oracleLoanPriceUsd).toBe(1.0);
    expect(metrics.oraclePairPrice).toBe(5.0);
    expect(metrics.tvlUsd).toBeCloseTo(metrics.tvlTokens, 6);
    expect(metrics.tvlUsd).toBeCloseTo(2_450_000, 6);
  });

  it('poolChart: buildPoolSeries anchors granular timeframes and applies sessionFlowUsd to the last bucket', () => {
    const nowSec = 1_766_260_000;
    const tvlUsd = 2_500_000;
    const sessionFlowUsd = 125_000;
    for (const { tf, buckets } of GRANULAR_TIMEFRAMES) {
      const input = {
        marketId: 0,
        tvlUsd,
        supplyAprPct: 5.5,
        borrowAprPct: 8.2,
        priceUsd: 5.12,
        utilizationPct: 74.3,
        timeframe: tf,
        sessionFlowUsd,
        nowSec,
      };
      const series = buildPoolSeries(input);
      expect(series).toHaveLength(buckets);
      expect(buildPoolSeries(input)).toEqual(series);

      const last = series[series.length - 1]!;
      expect(last.timestampSec).toBe(nowSec);
      expect(last.tvlUsd).toBe(tvlUsd + sessionFlowUsd);
      expect(last.supplyAprPct).toBe(5.5);
      expect(last.borrowAprPct).toBe(8.2);
      expect(last.priceUsd).toBe(5.12);
      expect(last.utilizationPct).toBe(74.3);
      expect(series[0]!.netFlowUsd).toBe(0);
      for (let i = 1; i < series.length; i++) {
        const point = series[i]!;
        expect(point.netFlowUsd).toBe(point.tvlUsd - series[i - 1]!.tvlUsd);
        expect(point.timestampSec).toBeGreaterThan(series[i - 1]!.timestampSec);
      }
      expect(last.netFlowUsd).toBeGreaterThan(0);
    }

    const noFlow = buildPoolSeries({
      marketId: 1,
      tvlUsd,
      supplyAprPct: 5.5,
      borrowAprPct: 8.2,
      priceUsd: 5.12,
      utilizationPct: 74.3,
      timeframe: '1h',
      sessionFlowUsd: 0,
      nowSec,
    });
    expect(noFlow[noFlow.length - 1]!.tvlUsd).toBe(tvlUsd);
    const outflow = buildPoolSeries({
      marketId: 1,
      tvlUsd,
      supplyAprPct: 5.5,
      borrowAprPct: 8.2,
      priceUsd: 5.12,
      utilizationPct: 74.3,
      timeframe: '1h',
      sessionFlowUsd: -50_000,
      nowSec,
    });
    expect(outflow[outflow.length - 1]!.tvlUsd).toBe(tvlUsd - 50_000);
  });

  it('poolChart: 1M/1y labels and 24h boundary duplicate tick disambiguation', () => {
    const daySec = Math.floor(new Date(2020, 11, 24, 12, 0, 0).getTime() / 1000);
    expect(formatPoolTimestampLabel(daySec, '1M')).toBe('Dec 24');
    expect(formatPoolTimestampLabel(daySec, '1y')).toBe('Dec 2020');
    const endSec = Math.floor(new Date(2020, 11, 25, 12, 0, 0).getTime() / 1000);
    const series: PoolChartPoint[] = Array.from({ length: 25 }, (_, i) => ({
      timestampSec: endSec - (24 - i) * 3600,
      tvlUsd: 1_000_000,
      netFlowUsd: 0,
      volumeUsd: 0,
      supplyAprPct: 4,
      borrowAprPct: 6,
      priceUsd: 5 + i * 0.01,
      utilizationPct: 70,
    }));
    for (const timeframe of ['24h', '1d', '30m'] as const) {
      const rec = createRecordingContext();
      drawPoolChart(rec.ctx, {
        width: 360,
        height: 200,
        series,
        metric: 'price',
        timeframe,
        lineStyle: 'line',
        showVolume: false,
        showGrid: false,
        showLastLine: false,
      });
      expect(rec.calls.fillTexts).toContain('Dec 24');
      expect(rec.calls.fillTexts.filter((t) => t === '12:00')).toHaveLength(1);
      const axisLabels = rec.calls.fillTexts.filter((t) =>
        /^(Dec 24|\d{2}:\d{2})$/.test(t)
      );
      expect(axisLabels[0]).toBe('Dec 24');
      expect(axisLabels[axisLabels.length - 1]).toBe('12:00');
      expect(new Set(axisLabels).size).toBe(axisLabels.length);
    }
  });

  it('poolChart: 1y full-window axis labels use readable mon YYYY format', () => {
    const endSec = Math.floor(new Date(2025, 11, 25, 14, 30, 0).getTime() / 1000);
    const series: PoolChartPoint[] = Array.from({ length: 60 }, (_, i) => ({
      timestampSec: endSec - Math.round(((59 - i) * 365 * 86_400) / 59),
      tvlUsd: 1_000_000,
      netFlowUsd: 0,
      volumeUsd: 0,
      supplyAprPct: 4,
      borrowAprPct: 6,
      priceUsd: 5 + Math.sin(i / 5) * 0.1,
      utilizationPct: 70,
    }));
    const rec = createRecordingContext();
    drawPoolChart(rec.ctx, {
      width: 420,
      height: 200,
      series,
      metric: 'price',
      timeframe: '1y',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    });
    const yearLabels = rec.calls.fillTexts.filter((t) =>
      /^[A-Z][a-z]{2} \d{4}$/.test(t)
    );
    expect(yearLabels.length).toBeGreaterThanOrEqual(2);
    expect(new Set(yearLabels).size).toBeGreaterThan(1);
    expect(yearLabels).toContain('Dec 2024');
    expect(yearLabels).toContain('Dec 2025');
    expect(yearLabels.some((t) => /\d{2}:\d{2}/.test(t))).toBe(false);
  });

  it('poolChart: drawPoolChart renders area, line, and step styles distinctly', () => {
    const series = makeSeries(5);
    const base: PoolChartDrawOptions = {
      width: 320,
      height: 180,
      series,
      metric: 'tvl',
      timeframe: '24h',
      lang: 'en',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };

    const lineRec = createRecordingContext();
    const lineResult = drawPoolChart(lineRec.ctx, { ...base, lineStyle: 'line' });
    expect(lineResult.latest).toBe(series[4]);
    expect(lineRec.calls.strokes).toHaveLength(1);
    expect(lineRec.calls.fills).toHaveLength(0);
    expect(lineRec.calls.strokes[0]!.strokeStyle).toBe('#5fd4a2');
    expect(lineRec.calls.strokes[0]!.lineWidth).toBe(2);
    expect(lineRec.calls.strokes[0]!.path.filter((p) => p.type === 'line')).toHaveLength(4);

    const stepRec = createRecordingContext();
    drawPoolChart(stepRec.ctx, { ...base, lineStyle: 'step' });
    expect(stepRec.calls.strokes).toHaveLength(1);
    expect(stepRec.calls.fills).toHaveLength(0);
    expect(stepRec.calls.strokes[0]!.path.filter((p) => p.type === 'line')).toHaveLength(8);

    const areaRec = createRecordingContext();
    drawPoolChart(areaRec.ctx, { ...base, lineStyle: 'area' });
    expect(areaRec.calls.fills.length).toBeGreaterThanOrEqual(1);
    expect(areaRec.calls.fills[0]!.path.length).toBeGreaterThanOrEqual(7);
    expect(areaRec.calls.strokes).toHaveLength(1);
    expect(areaRec.calls.strokes[0]!.path.filter((p) => p.type === 'line')).toHaveLength(4);
  });

  it('poolChart: drawPoolChart supports logScale and falls back to linear for zero values', () => {
    const logSeries = makeSeries(3).map((point, i) => ({
      ...point,
      tvlUsd: [100, 1_000, 10_000][i]!,
    }));
    const base: PoolChartDrawOptions = {
      width: 360,
      height: 200,
      series: logSeries,
      metric: 'tvl',
      timeframe: '24h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };

    const logRec = createRecordingContext();
    drawPoolChart(logRec.ctx, { ...base, logScale: true });
    const linearRec = createRecordingContext();
    drawPoolChart(linearRec.ctx, { ...base, logScale: false });
    const logPts = logRec.calls.strokes[0]!.path.filter(
      (p) => p.type === 'move' || p.type === 'line'
    );
    const linearPts = linearRec.calls.strokes[0]!.path.filter(
      (p) => p.type === 'move' || p.type === 'line'
    );
    expect(logPts).toHaveLength(3);
    expect(linearPts).toHaveLength(3);
    expect(logPts[0]!.y!).toBeGreaterThan(logPts[1]!.y!);
    expect(logPts[1]!.y!).toBeGreaterThan(logPts[2]!.y!);
    const logMid = logPts[1]!.y!;
    const logEndsMid = (logPts[0]!.y! + logPts[2]!.y!) / 2;
    expect(Math.abs(logMid - logEndsMid)).toBeLessThan(1e-6);
    const linearMid = linearPts[1]!.y!;
    const linearEndsMid = (linearPts[0]!.y! + linearPts[2]!.y!) / 2;
    expect(Math.abs(linearMid - linearEndsMid)).toBeGreaterThan(10);

    const zeroSeries = makeSeries(3).map((point, i) => ({
      ...point,
      tvlUsd: [0, 100, 1_000][i]!,
    }));
    const zeroLogRec = createRecordingContext();
    drawPoolChart(zeroLogRec.ctx, { ...base, series: zeroSeries, logScale: true });
    const zeroLinearRec = createRecordingContext();
    drawPoolChart(zeroLinearRec.ctx, { ...base, series: zeroSeries, logScale: false });
    const coords = (rec: RecordingContext) =>
      rec.calls.strokes[0]!.path.map((p) => [p.x, p.y]);
    expect(coords(zeroLogRec)).toEqual(coords(zeroLinearRec));
    for (const [x, y] of coords(zeroLogRec)) {
      expect(Number.isFinite(x)).toBe(true);
      expect(Number.isFinite(y)).toBe(true);
    }
  });

  it('poolChart: drawPoolChart honors showVolume, showGrid and showLastLine toggles', () => {
    const series = makeSeries(6).map((point, i) => ({ ...point, tvlUsd: 100 + i * 10 }));
    const base: PoolChartDrawOptions = {
      width: 320,
      height: 180,
      series,
      metric: 'tvl',
      timeframe: '24h',
      lang: 'en',
      lineStyle: 'line',
    };

    const volumeOn = createRecordingContext();
    drawPoolChart(volumeOn.ctx, { ...base, showVolume: true, showGrid: false, showLastLine: false });
    expect(volumeOn.calls.fillRects.length).toBeGreaterThan(0);
    expect(volumeOn.calls.fillTexts).toContain('Net flow');

    const volumeOff = createRecordingContext();
    drawPoolChart(volumeOff.ctx, { ...base, showVolume: false, showGrid: false, showLastLine: false });
    expect(volumeOff.calls.fillRects).toHaveLength(0);
    expect(volumeOff.calls.fillTexts).not.toContain('Net flow');

    const gridOn = createRecordingContext();
    drawPoolChart(gridOn.ctx, { ...base, showVolume: false, showGrid: true, showLastLine: false });
    const gridColor = 'rgba(255, 255, 255, 0.06)';
    expect(gridOn.calls.strokes.some((stroke) => stroke.strokeStyle === gridColor)).toBe(true);

    const gridOff = createRecordingContext();
    drawPoolChart(gridOff.ctx, { ...base, showVolume: false, showGrid: false, showLastLine: false });
    expect(gridOff.calls.strokes.some((stroke) => stroke.strokeStyle === gridColor)).toBe(false);
    expect(gridOff.calls.strokes).toHaveLength(1);

    const lastOn = createRecordingContext();
    drawPoolChart(lastOn.ctx, { ...base, showVolume: false, showGrid: false, showLastLine: true });
    const dashedColor = 'rgba(95, 212, 162, 0.42)';
    const dashedStroke = lastOn.calls.strokes.find((stroke) => stroke.strokeStyle === dashedColor);
    expect(dashedStroke).toBeDefined();
    expect(dashedStroke!.dash).toEqual([3, 3]);
    expect(lastOn.calls.fillTexts).toContain('$150.00');

    const lastOff = createRecordingContext();
    drawPoolChart(lastOff.ctx, { ...base, showVolume: false, showGrid: false, showLastLine: false });
    expect(lastOff.calls.strokes.some((stroke) => stroke.strokeStyle === dashedColor)).toBe(false);
    expect(lastOff.calls.fillTexts).not.toContain('$150.00');
    expect(lastOff.calls.strokes).toHaveLength(1);
  });

  it('poolChart: drawPoolChart overlays MA7 and EMA20 with legend and distinct stroke styles', () => {
    const series = makeSeries(30);
    const base: PoolChartDrawOptions = {
      width: 360,
      height: 200,
      series,
      metric: 'tvl',
      timeframe: '1h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };

    const onRec = createRecordingContext();
    drawPoolChart(onRec.ctx, { ...base, showMa7: true, showEma20: true });
    expect(onRec.calls.fillTexts).toEqual(expect.arrayContaining(['MA7', 'EMA20']));
    const maStroke = onRec.calls.strokes.find(
      (stroke) => stroke.strokeStyle === '#e2b66d' && stroke.lineWidth === 1.25
    );
    const emaStroke = onRec.calls.strokes.find(
      (stroke) => stroke.strokeStyle === '#8db6e2' && stroke.lineWidth === 1.25
    );
    expect(maStroke).toBeDefined();
    expect(emaStroke).toBeDefined();
    expect(maStroke!.path.length).toBe(30);
    expect(emaStroke!.path.length).toBe(30);

    const offRec = createRecordingContext();
    drawPoolChart(offRec.ctx, { ...base, showMa7: false, showEma20: false });
    expect(offRec.calls.fillTexts).not.toContain('MA7');
    expect(offRec.calls.fillTexts).not.toContain('EMA20');
    expect(
      offRec.calls.strokes.some(
        (stroke) => stroke.strokeStyle === '#e2b66d' || stroke.strokeStyle === '#8db6e2'
      )
    ).toBe(false);
  });

  it('poolChart: drawPoolChart maps zoomed hover coordinates back to raw indices and computes visible stats', () => {
    const series = makeSeries(10).map((point, i) => ({
      ...point,
      tvlUsd: 100 + i * 10,
      netFlowUsd: i === 0 ? 0 : i,
    }));
    const base: PoolChartDrawOptions = {
      width: 360,
      height: 200,
      series,
      metric: 'tvl',
      timeframe: '1h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
      viewStart: 3,
      viewEnd: 7,
    };

    const result = drawPoolChart(createRecordingContext().ctx, { ...base, hoverNormX: 0.5 });
    expect(result.hovered).not.toBeNull();
    expect(result.hovered!.index).toBe(5);
    expect(result.hovered!.point).toBe(series[5]);
    expect(result.latest).toBe(series[9]);
    expect(result.periodNetFlowUsd).toBe(22);
    expect(result.changePct).toBeCloseTo(30.76923076923077, 8);
    expect(result.minVal).toBe(130);
    expect(result.maxVal).toBe(170);

    expect(
      drawPoolChart(createRecordingContext().ctx, { ...base, hoverNormX: 0 }).hovered!.index
    ).toBe(3);
    expect(
      drawPoolChart(createRecordingContext().ctx, { ...base, hoverNormX: 1 }).hovered!.index
    ).toBe(7);
  });

  it('poolChart: drawPoolChart draws livePulsePhase only when the series endpoint is visible', () => {
    const series = makeSeries(6);
    const base: PoolChartDrawOptions = {
      width: 320,
      height: 180,
      series,
      metric: 'tvl',
      timeframe: '1h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };

    const fullView = createRecordingContext();
    drawPoolChart(fullView.ctx, { ...base, livePulsePhase: 0.5 });
    expect(fullView.calls.arcs).toHaveLength(2);
    const halo = fullView.calls.arcs.find((arc) => Math.abs(arc.r - 7.75) < 1e-9);
    expect(halo).toBeDefined();
    expect(halo!.fillStyle).toBe('rgba(95, 212, 162, 0.130)');
    const dot = fullView.calls.arcs.find((arc) => Math.abs(arc.r - 2.6) < 1e-9);
    expect(dot).toBeDefined();
    expect(dot!.fillStyle).toBe('#5fd4a2');

    const zoomed = createRecordingContext();
    drawPoolChart(zoomed.ctx, {
      ...base,
      viewStart: 0,
      viewEnd: 4,
      livePulsePhase: 0.5,
    });
    expect(zoomed.calls.arcs).toHaveLength(0);

    const pricePulse = createRecordingContext();
    drawPoolChart(pricePulse.ctx, {
      ...base,
      metric: 'price',
      livePulsePhase: 0,
    });
    expect(pricePulse.calls.arcs.some((arc) => arc.fillStyle === '#f5f5f6')).toBe(true);
  });

  it('marketsView: demo sparklines ignore cached real history and never request live history', () => {
    const recording = createRecordingContext();
    const canvas = {
      dataset: { sparkMarket: '0' } as Record<string, string>,
      width: 76,
      height: 24,
      getContext: () => recording.ctx,
    };
    const g = globalThis as any;
    const prevDoc = g.document;
    const ensureCalls: number[] = [];
    try {
      g.document = { querySelectorAll: () => [canvas] };
      const realHistory = makeLiveHistory('7d', [
        [1_766_260_000, 1],
        [1_766_260_600, 2],
      ]);
      const demoCtx = {
        state: { mode: 'demo', livePriceHistory: { '0:7d': realHistory } },
        sortedMarkets: () => [DEMO_MARKETS[0]!],
        ensureSparklineHistory: (id: number) => {
          ensureCalls.push(id);
        },
      } as unknown as MarketsViewContext;
      drawMarketSparklines(demoCtx);
      expect(ensureCalls).toEqual([]);
      expect(recording.calls.strokes).toHaveLength(0);
      expect(recording.calls.fillTexts).toContain('—');
      expect(canvas.dataset.sparkState).toBe('empty');

      const liveRecording = createRecordingContext();
      const liveCanvas = {
        dataset: { sparkMarket: '0' } as Record<string, string>,
        width: 76,
        height: 24,
        getContext: () => liveRecording.ctx,
      };
      g.document = { querySelectorAll: () => [liveCanvas] };
      const liveCtx = {
        state: { mode: 'mainnet', livePriceHistory: { '0:7d': realHistory } },
        sortedMarkets: () => [DEMO_MARKETS[0]!],
        ensureSparklineHistory: () => undefined,
      } as unknown as MarketsViewContext;
      drawMarketSparklines(liveCtx);
      expect(liveRecording.calls.strokes.length).toBeGreaterThan(0);
      expect(liveCanvas.dataset.sparkState).toBe('ready');
    } finally {
      if (prevDoc === undefined) delete g.document;
      else g.document = prevDoc;
    }
  });

  it('poolChart: drawMiniSparkline handles normal, empty, single-point and flat arrays', () => {
    const normal = createRecordingContext();
    expect(() => drawMiniSparkline(normal.ctx, 120, 32, [1, 2, 3, 4, 2.5])).not.toThrow();
    expect(normal.calls.clearRect).toHaveLength(1);
    expect(normal.calls.fills.length).toBeGreaterThanOrEqual(1);
    expect(normal.calls.strokes).toHaveLength(1);
    expect(normal.calls.strokes[0]!.strokeStyle).toBe('#5fd4a2');
    for (const entry of normal.calls.strokes[0]!.path) {
      expect(Number.isFinite(entry.x)).toBe(true);
      expect(Number.isFinite(entry.y)).toBe(true);
    }

    const negative = createRecordingContext();
    drawMiniSparkline(negative.ctx, 120, 32, [4, 3, 2, 1], false);
    expect(negative.calls.strokes[0]!.strokeStyle).toBe('#d98791');

    const empty = createRecordingContext();
    expect(() => drawMiniSparkline(empty.ctx, 120, 32, [])).not.toThrow();
    expect(empty.calls.clearRect).toHaveLength(1);
    expect(empty.calls.fills).toHaveLength(0);
    expect(empty.calls.strokes).toHaveLength(0);

    const single = createRecordingContext();
    drawMiniSparkline(single.ctx, 120, 32, [5]);
    expect(single.calls.clearRect).toHaveLength(1);
    expect(single.calls.fills.length).toBeGreaterThanOrEqual(1);
    expect(single.calls.strokes).toHaveLength(1);
    const singlePath = single.calls.strokes[0]!.path;
    expect(singlePath).toHaveLength(2);
    expect(singlePath[0]!.y).toBe(16);
    expect(singlePath[1]!.y).toBe(16);
    for (const entry of singlePath) {
      expect(Number.isFinite(entry.x)).toBe(true);
      expect(Number.isFinite(entry.y)).toBe(true);
    }

    const flat = createRecordingContext();
    drawMiniSparkline(flat.ctx, 120, 32, [3, 3, 3, 3]);
    expect(flat.calls.fills.length).toBeGreaterThanOrEqual(1);
    expect(flat.calls.strokes).toHaveLength(1);
    const flatPath = flat.calls.strokes[0]!.path;
    expect(flatPath).toHaveLength(2);
    expect(flatPath[0]!.y).toBe(16);
    expect(flatPath[1]!.y).toBe(16);
    for (const entry of flatPath) {
      expect(Number.isFinite(entry.x)).toBe(true);
      expect(Number.isFinite(entry.y)).toBe(true);
    }
  });

  it('poolChart: exports plot geometry and maps pointer coordinates over the plot area only', () => {
    const series = makeSeries(10);
    const base: PoolChartDrawOptions = {
      width: 140,
      height: 180,
      series,
      metric: 'price',
      timeframe: '1h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
      quoteUnit: 'GRAM',
    };
    const rec = createRecordingContext();
    const result = drawPoolChart(rec.ctx, base);
    const plot = result.plot;
    expect(plot.width).toBe(140);
    expect(plot.plotRight).toBeCloseTo(plot.plotLeft + plot.plotW, 9);
    expect(plot.plotW).toBeLessThan(140 * 0.6);
    const pointX = (i: number) =>
      plot.plotLeft + (i / (series.length - 1)) * plot.plotW;
    const norm = poolChartClientXToPlotNormX(plot, pointX(7), 0, plot.width);
    expect(norm).toBeCloseTo(7 / 9, 9);
    const hovered = drawPoolChart(createRecordingContext().ctx, {
      ...base,
      hoverNormX: norm,
    });
    expect(hovered.hovered?.index).toBe(7);
    expect(poolChartClientXToPlotNormX(plot, 139, 0, plot.width)).toBe(1);
    expect(poolChartClientDxToPlotFraction(plot, plot.plotW, plot.width)).toBeCloseTo(
      1,
      9
    );
    expect(
      poolChartClientXToPlotNormX(plot, pointX(3) * 2, 0, plot.width * 2)
    ).toBeCloseTo(3 / 9, 9);

    // Right-edge geometry: pointer at/over the plot right edge clamps to the
    // last visible point (including under CSS scaling and outside the canvas).
    const rightEdgeNorm = poolChartClientXToPlotNormX(plot, plot.plotRight, 0, plot.width);
    expect(rightEdgeNorm).toBe(1);
    expect(
      drawPoolChart(createRecordingContext().ctx, {
        ...base,
        hoverNormX: rightEdgeNorm,
      }).hovered?.index
    ).toBe(series.length - 1);
    expect(
      poolChartClientXToPlotNormX(plot, plot.plotRight + 50, 0, plot.width)
    ).toBe(1);
    expect(
      poolChartClientXToPlotNormX(plot, 25 + plot.plotRight * 2, 25, plot.width * 2)
    ).toBe(1);
    const nearRightNorm = poolChartClientXToPlotNormX(plot, pointX(8.6), 0, plot.width);
    expect(
      drawPoolChart(createRecordingContext().ctx, {
        ...base,
        hoverNormX: nearRightNorm,
      }).hovered?.index
    ).toBe(series.length - 1);
  });

  it('poolChart: x axis is time-proportional for irregular data and falls back to index', () => {
    const baseSec = 1_766_260_000;
    const times = [baseSec, baseSec + 10, baseSec + 100, baseSec + 110];
    const series = makeSeries(4).map((point, i) => ({
      ...point,
      timestampSec: times[i]!,
      priceUsd: 5 + i * 0.1,
    }));
    const opts: PoolChartDrawOptions = {
      width: 420,
      height: 200,
      series,
      metric: 'price',
      timeframe: '24h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };
    const rec = createRecordingContext();
    const result = drawPoolChart(rec.ctx, opts);
    const plot = result.plot;
    const stroke = rec.calls.strokes.find((s) => s.lineWidth === 2)!;
    const points = stroke.path.filter((p) => p.type === 'move' || p.type === 'line');
    expect(points).toHaveLength(4);
    expect(points[0]!.x).toBeCloseTo(plot.plotLeft, 6);
    expect(points[1]!.x).toBeCloseTo(plot.plotLeft + plot.plotW * (10 / 110), 6);
    expect(points[2]!.x).toBeCloseTo(plot.plotLeft + plot.plotW * (100 / 110), 6);
    expect(points[3]!.x).toBeCloseTo(plot.plotRight, 6);

    const hoverFirst = drawPoolChart(createRecordingContext().ctx, {
      ...opts,
      hoverNormX: 10 / 110,
    });
    expect(hoverFirst.hovered?.index).toBe(1);
    const hoverSecond = drawPoolChart(createRecordingContext().ctx, {
      ...opts,
      hoverNormX: 100 / 110,
    });
    expect(hoverSecond.hovered?.index).toBe(2);

    const invalidSeries = series.map((point) => ({ ...point, timestampSec: 0 }));
    const invalidRec = createRecordingContext();
    const invalidResult = drawPoolChart(invalidRec.ctx, {
      ...opts,
      series: invalidSeries,
    });
    const invalidPoints = invalidRec.calls.strokes
      .find((s) => s.lineWidth === 2)!
      .path.filter((p) => p.type === 'move' || p.type === 'line');
    expect(invalidPoints).toHaveLength(4);
    expect(invalidPoints[1]!.x).toBeCloseTo(
      invalidResult.plot.plotLeft + invalidResult.plot.plotW / 3,
      6
    );
  });

  it('poolChart: axis labels adapt to visible zoom span, dedupe, and hover readouts keep HH:MM', () => {
    const endSec = Math.floor(new Date(2025, 11, 25, 14, 30, 0).getTime() / 1000);
    expect(formatPoolTimestampLabel(endSec, '1y')).toBe('Dec 2025');
    expect(formatPoolHoverTimestampLabel(endSec, '24h')).toBe('14:30');
    for (const tf of ['7d', '30d', '90d'] as const) {
      expect(formatPoolHoverTimestampLabel(endSec, tf)).toContain('14:30');
    }
    expect(formatExchangeChartTime('en', endSec, '7d')).toContain('14:30');
    expect(formatPoolHoverTimestampLabel(endSec, '7d', 'en', 20 * 3600)).toBe(
      '14:30'
    );

    const yearSeries: PoolChartPoint[] = makeSeries(60).map((point, i) => ({
      ...point,
      timestampSec: endSec - Math.round(((59 - i) * 365 * 86400) / 59),
      priceUsd: 5 + Math.sin(i / 5) * 0.1,
    }));
    const baseOpts: PoolChartDrawOptions = {
      width: 420,
      height: 200,
      series: yearSeries,
      metric: 'price',
      timeframe: '1y',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };
    const zoomRec = createRecordingContext();
    drawPoolChart(zoomRec.ctx, { ...baseOpts, viewStart: 54, viewEnd: 59 });
    const zoomLabels = zoomRec.calls.fillTexts.filter((t) =>
      /^[A-Z][a-z]{2} \d{1,2}$/.test(t)
    );
    expect(zoomLabels.length).toBeGreaterThanOrEqual(2);
    expect(new Set(zoomLabels).size).toBeGreaterThan(1);

    const weekSeries: PoolChartPoint[] = makeSeries(42).map((point, i) => ({
      ...point,
      timestampSec: endSec - Math.round(((41 - i) * 7 * 86400) / 41),
      priceUsd: 5 + Math.sin(i / 4) * 0.05,
    }));
    const weekRec = createRecordingContext();
    drawPoolChart(weekRec.ctx, {
      ...baseOpts,
      series: weekSeries,
      timeframe: '7d',
      viewStart: 36,
      viewEnd: 41,
    });
    const weekTimeLabels = weekRec.calls.fillTexts.filter((t) =>
      /^\d{2}:\d{2}$/.test(t)
    );
    expect(weekTimeLabels.length).toBeGreaterThanOrEqual(2);
    expect(new Set(weekTimeLabels).size).toBeGreaterThan(1);

    const collisionSeries: PoolChartPoint[] = makeSeries(5).map((point, i) => {
      const hourOffset = [0, 1, 4, 48, 72][i]!;
      return {
        ...point,
        timestampSec: endSec - 72 * 3600 + hourOffset * 3600,
        priceUsd: 5 + i * 0.01,
      };
    });
    const collisionRec = createRecordingContext();
    drawPoolChart(collisionRec.ctx, {
      ...baseOpts,
      series: collisionSeries,
      timeframe: '7d',
    });
    const dateLabels = collisionRec.calls.fillTexts.filter((t) =>
      /^[A-Z][a-z]{2} \d{1,2}(?: \d{2}:\d{2})?$/.test(t)
    );
    expect(new Set(dateLabels).size).toBe(dateLabels.length);
    expect(dateLabels.filter((t) => t === 'Dec 22')).toHaveLength(1);
  });

  it('poolChart: zero-flow series draws no fake 1px bars', () => {
    const series = makeSeries(5).map((point) => ({ ...point, netFlowUsd: 0 }));
    const rec = createRecordingContext();
    const result = drawPoolChart(rec.ctx, {
      width: 320,
      height: 180,
      series,
      metric: 'tvl',
      timeframe: '24h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: true,
      showGrid: false,
      showLastLine: false,
    });
    expect(result.periodNetFlowUsd).toBe(0);
    expect(rec.calls.fillRects).toHaveLength(0);
  });

  it('poolChart: TVL net-flow bars are centered on time-scaled xFor(i) positions', () => {
    const baseSec = 1_766_260_000;
    const offsets = [0, 10, 25, 60, 100, 160, 220];
    const series: PoolChartPoint[] = offsets.map((offset, i) => ({
      timestampSec: baseSec + offset * 3600,
      tvlUsd: 1_000_000 + i * 10_000,
      netFlowUsd: i === 0 ? 0 : 1000 + i * 500,
      volumeUsd: 0,
      supplyAprPct: 4,
      borrowAprPct: 6,
      priceUsd: 5,
      utilizationPct: 70,
    }));
    const rec = createRecordingContext();
    const result = drawPoolChart(rec.ctx, {
      width: 420,
      height: 220,
      series,
      metric: 'tvl',
      timeframe: '7d',
      lang: 'en',
      lineStyle: 'line',
      showVolume: true,
      showGrid: false,
      showLastLine: false,
    });
    const mainLine = rec.calls.strokes.find(
      (s) => s.strokeStyle === '#5fd4a2' && s.lineWidth === 2
    );
    expect(mainLine).toBeDefined();
    const linePts = mainLine!.path.filter((p) => p.type === 'move' || p.type === 'line');
    expect(linePts).toHaveLength(series.length);
    const bars = rec.calls.fillRects.filter((r) => r.w > 0 && r.h > 0);
    expect(bars).toHaveLength(series.length - 1);
    const plot = result.plot;
    for (let i = 1; i < series.length - 1; i += 1) {
      const bar = bars[i - 1]!;
      const center = bar.x + bar.w / 2;
      expect(center).toBeCloseTo(linePts[i]!.x!, 6);
      expect(bar.x).toBeGreaterThanOrEqual(plot.plotLeft);
      expect(bar.x + bar.w).toBeLessThanOrEqual(plot.plotRight);
    }
    // The last bar stays clamped inside the plot right edge.
    const lastBar = bars[bars.length - 1]!;
    expect(lastBar.x).toBeGreaterThanOrEqual(plot.plotLeft);
    expect(lastBar.x + lastBar.w).toBeCloseTo(plot.plotRight, 6);
  });

  it('tradeView: history normalization filters windows, ignores invalid timestamps, dedupes and derives real net flow', () => {
    const end = 1_766_260_000;
    const history: LivePriceHistoryResult = makeLiveHistory('24h', [
      [end - 3 * 86400, 1],
      [0, 2],
      [end - 86400, 5],
      [end - 43200, 5.5],
      [end - 43200, 5.6],
    ]);
    const series = priceSeriesFromHistory(history);
    expect(series.map((p) => p.timestampSec)).toEqual([
      end - 86400,
      end - 43200,
    ]);
    expect(series[0]!.priceUsd).toBe(5);
    expect(series[1]!.priceUsd).toBe(5.6);

    const rawPoints = normalizeMarketHistoryPoints([
      {
        timestampSec: 100,
        tvlUsd: 1000,
        supplyAprPct: 1,
        borrowAprPct: 2,
        utilizationPct: 3,
        volumeUsd: 77,
      },
      {
        timestampSec: 0,
        tvlUsd: 999,
        supplyAprPct: 1,
        borrowAprPct: 2,
        utilizationPct: 3,
      },
      {
        timestampSec: 200,
        tvlUsd: 1250,
        supplyAprPct: 1,
        borrowAprPct: 2,
        utilizationPct: 3,
        volumeUsd: 11,
      },
      {
        timestampSec: 200,
        tvlUsd: 1300,
        supplyAprPct: 1,
        borrowAprPct: 2,
        utilizationPct: 3,
        volumeUsd: 88,
      },
    ]);
    expect(rawPoints).toHaveLength(2);
    expect((rawPoints[1] as any).volumeUsd).toBe(88);
    expect(
      normalizeMarketHistoryPoints(rawPoints, { startSec: 150, endSec: 250 }).map(
        (p) => p.timestampSec
      )
    ).toEqual([200]);
    const chartPoints = poolChartPointsFromRealHistory(rawPoints);
    expect(chartPoints.map((p) => p.netFlowUsd)).toEqual([0, 300]);
    expect(chartPoints.map((p) => p.volumeUsd)).toEqual([77, 88]);
  });

  it('tradeView: priceSeriesForChart drops stale pre-window history after a large live gap', () => {
    const market = DEMO_MARKETS[0]!;
    const fetchedAt = 2_000_000;
    const history = makeLiveHistory('24h', [
      [fetchedAt - 5 * 86400, 4],
      [fetchedAt - 4 * 86400, 4.1],
    ]);
    const ctx = makeTradeChartCtx({
      livePrices: makeLiveSnapshot(5, 5.5, 1, fetchedAt),
    });
    const series = priceSeriesForChart(ctx, market, history);
    expect(series).toHaveLength(1);
    expect(series[0]!.timestampSec).toBe(fetchedAt);
    expect(series[0]!.priceUsd).toBe(5);
  });

  it('tradeView: priceSeriesForChart appends live point in the same currency as USDT-pair history', () => {
    const market = DEMO_MARKETS[0]!;
    const market2 = DEMO_MARKETS[2]!;
    const fetchedAt = 1_766_265_000;
    const ctx = makeTradeChartCtx({
      livePrices: makeLiveSnapshot(5.6, 5.7, 1.01, fetchedAt),
    });
    const usdHistory = makeLiveHistory('24h', [
      [fetchedAt - 7200, 5.0],
      [fetchedAt - 3600, 5.0],
    ]);
    const series = priceSeriesForChart(ctx, market, usdHistory);
    expect(series[series.length - 1]!.timestampSec).toBe(fetchedAt);
    expect(series[series.length - 1]!.priceUsd).toBeCloseTo(5.6, 9);
    const ratioHistory = makeLiveHistory('24h', [
      [fetchedAt - 7200, 1.01],
      [fetchedAt - 3600, 1.01],
    ]);
    const series2 = priceSeriesForChart(ctx, market2, ratioHistory);
    expect(series2[series2.length - 1]!.priceUsd).toBeCloseTo(5.7 / 5.6, 9);
  });

  it('tradeView: demo chart ignores cached real history and never fetches price history', async () => {
    const livePricesModule = require('../src/tma/src/livePrices');
    const fetchSpy = jest
      .spyOn(livePricesModule, 'fetchLivePairPriceHistory')
      .mockRejectedValue(new Error('demo must not fetch'));
    const dom = installFakeCanvasDom('poolExchangeCanvas');
    try {
      const market = DEMO_MARKETS[0]!;
      const realHistory = makeLiveHistory('7d', [
        [1_766_260_000, 1],
        [1_766_260_600, 2],
      ]);
      const ctx = makeTradeChartCtx(
        { mode: 'demo', livePriceHistory: { '0:7d': realHistory } },
        market
      );
      await ensureLivePriceHistory(ctx, market, '7d', true);
      expect(fetchSpy).not.toHaveBeenCalled();
      redrawExchangeChart(ctx);
      expect(fetchSpy).not.toHaveBeenCalled();
      const lineStrokes = dom.recording.calls.strokes.filter(
        (s) => s.lineWidth === 2 && s.strokeStyle === '#f5f5f6'
      );
      expect(lineStrokes.length).toBeGreaterThan(0);
      const maxLinePoints = Math.max(
        ...lineStrokes.map(
          (s) => s.path.filter((p) => p.type === 'line').length
        )
      );
      expect(maxLinePoints).toBeGreaterThan(10);
      expect(ctx.state.livePriceHistory['0:7d']).toBe(realHistory);
    } finally {
      dom.restore();
    }
  });

  it('tradeView: in-flight real history fetch does not leak into demo mode', async () => {
    const livePricesModule = require('../src/tma/src/livePrices');
    let resolveFetch!: (value: LivePriceHistoryResult | null) => void;
    const pending = new Promise<LivePriceHistoryResult | null>((resolve) => {
      resolveFetch = resolve;
    });
    const fetchSpy = jest
      .spyOn(livePricesModule, 'fetchLivePairPriceHistory')
      .mockReturnValue(pending);
    const market = DEMO_MARKETS[0]!;
    const ctx = makeTradeChartCtx({ mode: 'mainnet', livePriceHistory: {} }, market);
    const task = ensureLivePriceHistory(ctx, market, '1h', true);
    ctx.state.mode = 'demo';
    resolveFetch(
      makeLiveHistory('1h', [
        [1_766_260_000, 5],
        [1_766_260_600, 5.1],
      ])
    );
    await task;
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(ctx.state.livePriceHistory['0:1h']).toBeUndefined();
  });

  it('tradeView: ensureLivePriceHistory refreshes after TTL/force and redraws', async () => {
    const livePricesModule = require('../src/tma/src/livePrices');
    const dom = installFakeCanvasDom('poolExchangeCanvas');
    let nowMs = 1_800_000_000_000;
    const nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => nowMs);
    const historyA = makeLiveHistory('30d', [
      [1_760_000_000, 5],
      [1_760_003_600, 5.1],
    ]);
    const historyB = makeLiveHistory('30d', [
      [1_760_000_000, 6],
      [1_760_003_600, 6.1],
    ]);
    const historyC = makeLiveHistory('30d', [
      [1_760_000_000, 7],
      [1_760_003_600, 7.1],
    ]);
    const fetchSpy = jest
      .spyOn(livePricesModule, 'fetchLivePairPriceHistory')
      .mockResolvedValueOnce(historyA)
      .mockResolvedValueOnce(historyB)
      .mockResolvedValueOnce(historyC);
    try {
      const market = DEMO_MARKETS[1]!;
      const ctx = makeTradeChartCtx(
        {
          mode: 'mainnet',
          selectedMarketId: 1,
          chartTimeframe: '30d',
          livePriceHistory: {},
        },
        market
      );
      await ensureLivePriceHistory(ctx, market, '30d');
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      expect(ctx.state.livePriceHistory['1:30d']).toBe(historyA);
      const drawsAfterFirst = dom.recording.calls.clearRect.length;
      expect(drawsAfterFirst).toBeGreaterThan(0);
      await ensureLivePriceHistory(ctx, market, '30d');
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      nowMs += 61_000;
      await ensureLivePriceHistory(ctx, market, '30d');
      expect(fetchSpy).toHaveBeenCalledTimes(2);
      expect(ctx.state.livePriceHistory['1:30d']).toBe(historyB);
      expect(dom.recording.calls.clearRect.length).toBeGreaterThan(drawsAfterFirst);
      const drawsBeforeForce = dom.recording.calls.clearRect.length;
      await ensureLivePriceHistory(ctx, market, '30d', true);
      expect(fetchSpy).toHaveBeenCalledTimes(3);
      expect(ctx.state.livePriceHistory['1:30d']).toBe(historyC);
      expect(dom.recording.calls.clearRect.length).toBeGreaterThan(drawsBeforeForce);
    } finally {
      nowSpy.mockRestore();
      dom.restore();
    }
  });

  it('swapView: keeps last valid history on refresh error and shows loading while stale request is in flight', async () => {
    const dom = installFakeCanvasDom('swapChartCanvas', [
      'swapChartWrap',
      'swapChartOverlay',
      'swapChartOverlayTitle',
      'swapChartOverlaySub',
      'swapChartPairLabel',
      'swapChartLiveRate',
      'swapChartSource',
    ]);
    const nowSpy = jest.spyOn(Date, 'now');
    let nowMs = 1_800_000_000_000;
    nowSpy.mockImplementation(() => nowMs);
    try {
      const flush = async () => {
        await Promise.resolve();
        await Promise.resolve();
        await new Promise((resolve) => setTimeout(resolve, 0));
      };
      const state = createSwapViewState();
      state.offerToken = 'tsTON';
      state.askToken = 'USDT';
      state.chartTimeframe = '7d';
      const fetchMock = jest.fn();
      const ctx = {
        state,
        lang: () => 'en',
        mode: () => 'mainnet',
        tr: (_ru: string, en: string) => en,
        livePrices: () => null,
        walletConnected: () => false,
        walletAddressRaw: () => null,
        walletMode: () => null,
        walletConnectedChain: () => null,
        walletSendTransaction: () => null,
        walletBalances: () => null,
        openWalletModal: () => undefined,
        refreshWalletBalances: async () => undefined,
        applyDemoSwap: () => ({ ok: true }),
        currentNetworkId: () => 1,
        showToast: () => undefined,
        rerender: () => undefined,
        fetchPriceHistory: fetchMock,
      } as unknown as SwapViewContext;
      const valid = makeLiveHistory('7d', [
        [1_760_000_000, 5],
        [1_760_003_600, 5.1],
      ]);
      fetchMock.mockResolvedValueOnce(valid);
      redrawSwapChart(ctx);
      await flush();
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);
      const drawsAfterSuccess = dom.recording.calls.clearRect.length;

      nowMs += 61_000;
      fetchMock.mockRejectedValueOnce(new Error('network down'));
      redrawSwapChart(ctx);
      await flush();
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).not.toBe(
        'Price history unavailable'
      );
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);
      expect(dom.recording.calls.clearRect.length).toBeGreaterThan(drawsAfterSuccess);

      const state2 = createSwapViewState();
      state2.offerToken = 'GRAM';
      state2.askToken = 'USDT';
      state2.chartTimeframe = '30d';
      const fetchMock2 = jest.fn();
      const ctx2 = {
        ...ctx,
        state: state2,
        fetchPriceHistory: fetchMock2,
      } as unknown as SwapViewContext;
      fetchMock2.mockRejectedValueOnce(new Error('fail'));
      redrawSwapChart(ctx2);
      await flush();
      expect(fetchMock2).toHaveBeenCalledTimes(1);
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(false);
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).toBe(
        'Price history unavailable'
      );
      nowMs += 61_000;
      let resolveSecond!: (value: LivePriceHistoryResult | null) => void;
      const pending = new Promise<LivePriceHistoryResult | null>((resolve) => {
        resolveSecond = resolve;
      });
      fetchMock2.mockReturnValueOnce(pending);
      redrawSwapChart(ctx2);
      expect(fetchMock2).toHaveBeenCalledTimes(2);
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(false);
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).toContain(
        'Loading history'
      );
      resolveSecond(valid);
      await flush();
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);
    } finally {
      nowSpy.mockRestore();
      dom.restore();
    }
  });

  it('walletAdapter: getWalletOptions returns all 4 official wallets', () => {
    const adapter = createWalletAdapter({ win: {} });
    const wallets = adapter.getWalletOptions();
    expect(wallets).toHaveLength(4);
    expect(wallets.map((wallet) => wallet.id)).toEqual([
      'tonkeeper',
      'mytonwallet',
      'telegram-wallet',
      'tonhub',
    ]);
    expect(wallets.map((wallet) => wallet.name)).toEqual([
      'Tonkeeper',
      'MyTonWallet',
      'Wallet in Telegram',
      'Tonhub',
    ]);
    expect(wallets.map((wallet) => wallet.bridgeUrl)).toEqual([
      'https://bridge.tonapi.io/bridge',
      'https://tonconnectbridge.mytonwallet.org/bridge/',
      'https://walletbot.me/tonconnect-bridge/bridge',
      'https://connect.tonhubapi.com/tonconnect',
    ]);
    expect(wallets.map((wallet) => wallet.universalLink)).toEqual([
      'https://app.tonkeeper.com/ton-connect',
      'https://connect.mytonwallet.org',
      'https://t.me/wallet?attach=wallet',
      'https://tonhub.com/ton-connect',
    ]);
    for (const wallet of wallets) {
      expect(wallet.injectedAvailable).toBe(false);
      expect(wallet.bridgeUrl).toMatch(/^https:\/\//);
      expect(wallet.universalLink).toMatch(/^https:\/\//);
    }
    expect(wallets[0]!.jsBridgeKey).toBe('tonkeeper');
    expect(wallets[1]!.jsBridgeKey).toBe('mytonwallet');
    expect(wallets[2]!.jsBridgeKey).toBeUndefined();
    expect(wallets[3]!.jsBridgeKey).toBe('tonhub');
  });

  it('walletAdapter: DEFAULT_TEST_WALLET_ADDRESS is a valid Basechain wc=0 address', () => {
    expect(DEFAULT_TEST_WALLET_ADDRESS).toMatch(/^0:[0-9a-f]{64}$/);
    const parsed = Address.parse(DEFAULT_TEST_WALLET_ADDRESS);
    expect(parsed.workChain).toBe(0);
    expect(parsed.hash.length).toBe(32);
    const canonical = canonicalizeTonAddress(DEFAULT_TEST_WALLET_ADDRESS);
    expect(canonical.raw).toBe(DEFAULT_TEST_WALLET_ADDRESS);
    expect(canonical.workchain).toBe(0);
    expect(canonical.friendly).toMatch(/^UQ/);
    expect(canonical.friendlyBounceable).toMatch(/^EQ/);
    expect(canonical.hashHex).toBe(DEFAULT_TEST_WALLET_ADDRESS.slice(2));
    expect(validateTonAddress(DEFAULT_TEST_WALLET_ADDRESS).ok).toBe(true);
  });

  it('format: fmtCompactUsd, fmtPriceUsd and fmtPct produce stable strings', () => {
    expect(fmtCompactUsd(2_450_000)).toBe('$2.45M');
    expect(fmtCompactUsd(48_200)).toBe('$48.2K');
    expect(fmtCompactUsd(1_234)).toBe('$1.2K');
    expect(fmtCompactUsd(999)).toBe('$999');
    expect(fmtCompactUsd(1.23e9)).toBe('$1.23B');
    expect(fmtCompactUsd(1.234e12)).toBe('$1.23T');
    expect(fmtCompactUsd(0)).toBe('$0');
    expect(fmtCompactUsd(0.5)).toBe('$0.5');
    expect(fmtCompactUsd(-2_500_000)).toBe('-$2.5M');
    expect(fmtCompactUsd(Number.NaN)).toBe('—');
    expect(fmtCompactUsd(Number.POSITIVE_INFINITY)).toBe('—');

    expect(fmtPriceUsd(5.1)).toBe('$5.1000');
    expect(fmtPriceUsd(0.7374)).toBe('$0.7374');
    expect(fmtPriceUsd(12.4)).toBe('$12.40');
    expect(fmtPriceUsd(1_240)).toBe('$1,240.00');
    expect(fmtPriceUsd(-0.5)).toBe('-$0.5000');
    expect(fmtPriceUsd(Number.NaN)).toBe('—');

    expect(fmtPct(4.823)).toBe('4.82%');
    expect(fmtPct(7.4)).toBe('7.40%');
    expect(fmtPct(7.4, 1)).toBe('7.4%');
    expect(fmtPct(-1.234)).toBe('-1.23%');
    expect(fmtPct(Number.NaN)).toBe('—');
  });

  it('format: shortAddr truncates with ellipsis and preserves short or empty strings', () => {
    expect(shortAddr('0:1234567890abcdef')).toBe('0:1234…cdef');
    expect(shortAddr('UQabc')).toBe('UQabc');
    expect(shortAddr('')).toBe('');
    expect(shortAddr('UQDemoAegisPQ0000000000000000000000000000000001')).toBe(
      'UQDemo…0001'
    );
    expect(shortAddr('abcdefghijklmnop', 4, 3)).toBe('abcd…nop');
  });

  it('format: parseIndexedUnits and unitsToNumber convert human and base units safely', () => {
    expect(parseIndexedUnits('1500000', 6)).toBe(1_500_000n);
    expect(parseIndexedUnits(42, 9)).toBe(42n);
    expect(parseIndexedUnits('1.5', 6)).toBe(1_500_000n);
    expect(parseIndexedUnits('.5', 9)).toBe(500_000_000n);
    expect(parseIndexedUnits('0.25', 6)).toBe(250_000n);
    expect(parseIndexedUnits('+2.5', 6)).toBe(2_500_000n);
    expect(parseIndexedUnits(0.5, 6)).toBe(500_000n);
    expect(parseIndexedUnits(1.5, 6)).toBe(1_500_000n);
    expect(parseIndexedUnits(1_500n, 6)).toBe(1_500n);
    expect(parseIndexedUnits('-1', 6)).toBe(0n);
    expect(parseIndexedUnits('-1.5', 6)).toBe(0n);
    expect(parseIndexedUnits('', 6)).toBe(0n);
    expect(parseIndexedUnits('abc', 6)).toBe(0n);
    expect(parseIndexedUnits(Number.NaN, 6)).toBe(0n);
    expect(parseIndexedUnits(null, 6)).toBe(0n);
    expect(parseIndexedUnits(undefined, 6)).toBe(0n);
    expect(parseIndexedUnits(-5n, 6)).toBe(0n);

    expect(unitsToNumber(1_500_000n, 6)).toBe(1.5);
    expect(unitsToNumber(3_000_000_000n, 9)).toBe(3);
    expect(unitsToNumber(0n, 6)).toBe(0);
    expect(unitsToNumber(-1_500_000n, 6)).toBe(-1.5);
    expect(unitsToNumber(250_000n, 6)).toBe(0.25);
  });

  it('i18n: RU and EN dictionaries have exact key parity and zero Cyrillic in EN values', () => {
    const ruKeys = Object.keys(I18N.ru).sort();
    const enKeys = Object.keys(I18N.en).sort();
    expect(ruKeys.length).toBeGreaterThan(40);
    expect(enKeys).toEqual(ruKeys);
    for (const key of ruKeys) {
      const ruValue = I18N.ru[key]!;
      const enValue = I18N.en[key]!;
      expect(typeof ruValue).toBe('string');
      expect(ruValue.length).toBeGreaterThan(0);
      expect(typeof enValue).toBe('string');
      expect(enValue.length).toBeGreaterThan(0);
      expect(enValue).not.toMatch(/[\u0400-\u04FF]/);
    }
    expect(I18N.ru.markets_title).toMatch(/[\u0400-\u04FF]/);
    expect(I18N.en.markets_title).toBe('Markets');
  });

  it('i18n: localizeActionLabel localizes all 9 actions and passes unknown ids through', () => {
    const expectedRu: Record<string, string> = {
      supply: 'Внести',
      deposit_col: 'Внести обеспечение',
      borrow: 'Занять',
      repay: 'Погасить',
      withdraw_sup: 'Вывести вклад',
      withdraw_col: 'Вывести обеспечение',
      emergency_exit: 'Экстренный выход',
      claim_refund: 'Забрать возврат',
      wton_wrap: 'Обернуть GRAM → wTON',
    };
    const expectedEn: Record<string, string> = {
      supply: 'Supply',
      deposit_col: 'Deposit collateral',
      borrow: 'Borrow',
      repay: 'Repay',
      withdraw_sup: 'Withdraw supply',
      withdraw_col: 'Withdraw collateral',
      emergency_exit: 'Emergency exit',
      claim_refund: 'Claim refund',
      wton_wrap: 'Wrap GRAM → wTON',
    };
    expect(Object.keys(expectedRu)).toHaveLength(9);
    for (const action of Object.keys(expectedRu)) {
      expect(localizeActionLabel('ru', action)).toBe(expectedRu[action]);
      expect(localizeActionLabel('en', action)).toBe(expectedEn[action]);
    }
    expect(localizeActionLabel('ru', 'unknown_action')).toBe('unknown_action');
    expect(localizeActionLabel('en', 'unknown_action')).toBe('unknown_action');
  });

  it('landing main.ts keeps GitHub CTA, live prices, default network resolution, JSON summary, 199 Lean theorems and no buildFinalCta', () => {
    const src = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    expect(src).toContain(
      "import { fetchLiveMarketPrices, type LiveMarketPricesSnapshot } from './livePrices';"
    );
    expect(src).toContain(
      "const CANONICAL_GITHUB_URL = 'https://github.com/tinta-protocol/tinta'"
    );
    expect(src).toContain(
      "const FORMAL_SPEC_URL = 'https://github.com/tinta-protocol/tinta/tree/main/formal'"
    );
    expect(src).toContain(
      "const SPEC_DOCS_URL = 'https://github.com/tinta-protocol/tinta/tree/main/spec'"
    );
    expect(src).toContain(
      "'https://github.com/tinta-protocol/tinta/blob/main/spec/04-full-pq-wotsc256.md'"
    );
    expect(src).toContain('https://app-tinta.inf-dev.org/#${subRoute}');
    expect(src).not.toContain('data-placeholder-github');
    expect(src).not.toContain('toast_github_placeholder');
    expect(src).not.toContain('Repository will open at public release');
    expect(src).toContain('link.target = \'_blank\'');
    expect(src).toContain('link.rel = \'noopener noreferrer\'');
    expect(src).toContain("footerSectionLink(t('footer_about'), 'top')");
    expect(src).toContain("addStat('199', t('api_stat_theorems'))");
    expect(src).toContain('Diluted APR at post-deposit utilization');
    expect(src).toContain('resolveDefaultNetworkMode');
    expect(src).toContain('const initialNetworkMode = resolveDefaultNetworkMode();');
    expect(src).toContain('mode: initialNetworkMode');
    expect(src).not.toContain("mode: 'local'");
    expect(src).toContain('function formatCompactUsd(value: number): string');
    expect(src).toContain('tvlUsd: formatCompactUsd(metrics.tvlUsd)');
    expect(src).toContain('JSON.stringify(summary, null, 2)');
    expect(src).toContain("addStat('199', t('api_stat_theorems'))");
    expect(src).toContain('199/199');
    expect(src).not.toContain('buildFinalCta');
  });

  it('stonfiClient: exposes GRAM/STON/USDT/tsTON metadata and attribution', () => {
    expect(STONFI_ATTRIBUTION).toBe('Powered by STON.fi SDK');
    expect(Object.keys(STONFI_TOKENS).sort()).toEqual(['GRAM', 'STON', 'USDT', 'tsTON']);
    expect(STONFI_TOKENS.GRAM).toMatchObject({
      symbol: 'GRAM',
      legacySymbol: 'TON',
      decimals: 9,
      isNative: true,
    });
    expect(STONFI_TOKENS.GRAM.address).toBe(
      'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c'
    );
    expect(STONFI_TOKENS.USDT).toMatchObject({
      symbol: 'USDT',
      decimals: 6,
      isNative: false,
    });
    expect(STONFI_TOKENS.USDT.address).toBe(
      'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs'
    );
    expect(STONFI_TOKENS.tsTON).toMatchObject({
      symbol: 'tsTON',
      decimals: 9,
      isNative: false,
    });
    expect(STONFI_TOKENS.tsTON.address).toBe(
      'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav'
    );
    expect(STONFI_TOKENS.STON).toMatchObject({
      symbol: 'STON',
      decimals: 9,
      isNative: false,
    });
    expect(STONFI_TOKENS.STON.address).toBe(
      'EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO'
    );
  });

  it('stonfiClient: resolveStonFiReferralConfig defaults off and enforces basechain + 1..100 bps cap', () => {
    const valid = STONFI_TOKENS.USDT.address;
    const canonical = Address.parse(valid).toString({ bounceable: true, urlSafe: true });
    expect(MAX_STONFI_REFERRAL_BPS).toBe(100);

    expect(resolveStonFiReferralConfig({})).toBeUndefined();
    expect(
      resolveStonFiReferralConfig({ VITE_STONFI_REFERRAL_ADDRESS: valid })
    ).toBeUndefined();
    expect(
      resolveStonFiReferralConfig({
        VITE_STONFI_REFERRAL_ADDRESS: valid,
        VITE_STONFI_REFERRAL_BPS: '0',
      })
    ).toBeUndefined();
    expect(
      resolveStonFiReferralConfig({ VITE_STONFI_REFERRAL_BPS: '50' })
    ).toBeUndefined();

    for (const bps of ['1', '25', '100']) {
      const cfg = resolveStonFiReferralConfig({
        VITE_STONFI_REFERRAL_ADDRESS: valid,
        VITE_STONFI_REFERRAL_BPS: bps,
      });
      expect(cfg).toEqual({ address: canonical, bps: Number(bps) });
      expect(cfg!.referralAddress).toBe(canonical);
      expect(cfg!.referralBps).toBe(Number(bps));
    }

    const invalidAddresses = [
      '',
      '   ',
      'not-an-address',
      ` ${valid}`,
      new Address(-1, Buffer.alloc(32, 1)).toString({ bounceable: true, urlSafe: true }),
    ];
    for (const address of invalidAddresses) {
      expect(
        resolveStonFiReferralConfig({
          VITE_STONFI_REFERRAL_ADDRESS: address,
          VITE_STONFI_REFERRAL_BPS: '25',
        })
      ).toBeUndefined();
    }

    const invalidBps = ['101', '1000', '-1', '1.5', 'abc', '', '0'];
    for (const bps of invalidBps) {
      expect(
        resolveStonFiReferralConfig({
          VITE_STONFI_REFERRAL_ADDRESS: valid,
          VITE_STONFI_REFERRAL_BPS: bps,
        })
      ).toBeUndefined();
    }

    const clientSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/stonfiClient.ts'),
      'utf8'
    );
    expect(clientSrc).toContain('referralValue');
    expect(clientSrc).not.toContain('referralValue: referralValue ??');
    const swapViewSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/swapView.ts'),
      'utf8'
    );
    expect(swapViewSrc).toContain('resolveStonFiReferralConfig');
  });

  it('stonfiClient: simulateStonFiSwap parses a mock quote, validates payloads and clamps slippage', async () => {
    const OFFICIAL_V21_ROUTER = 'EQBjM7B2PKa82IPKrUFbMFaKeQDFGTMRnrvY1TmptC7Kxz7B';
    const OFFICIAL_V21_PTON = 'EQBnGWMCf3-FZZq1W4IWcWiGAc3PHuZ0_H-7sad2oY00o83S';
    const calls: string[] = [];
    const makeBody = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
      router_address: OFFICIAL_V21_ROUTER,
      router: {
        major_version: 2,
        minor_version: 1,
        pton_master_address: OFFICIAL_V21_PTON,
        pton_version: '2.1',
      },
      pool_address: STONFI_TOKENS.tsTON.address,
      offer_address: STONFI_TOKENS.GRAM.address,
      ask_address: STONFI_TOKENS.USDT.address,
      offer_units: '10000000000',
      ask_units: '7400000',
      min_ask_units: '7300000',
      swap_rate: '0.74',
      price_impact: '0.012',
      fee_percent: '0.003',
      fee_units: '21000000',
      gas_params: {
        forward_gas: '150000000',
        estimated_gas_consumption: '80000000',
      },
      slippage_tolerance: '0.01',
      ...overrides,
    });
    const makeFetch = (
      bodyForCall: (url: string) => Record<string, unknown>
    ): typeof fetch =>
      (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify(bodyForCall(url)),
        };
      }) as unknown as typeof fetch;

    const fetchImpl = makeFetch(() => makeBody());
    const sim = await simulateStonFiSwap({
      offerToken: 'GRAM',
      askToken: 'USDT',
      offerAmount: 10,
      slippagePct: 1,
      fetchImpl,
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toContain('offer_address=');
    expect(calls[0]).toContain('units=10000000000');
    expect(calls[0]).toContain('slippage_tolerance=0.01');
    expect(new URL(calls[0]!).searchParams.has('referral_address')).toBe(false);
    expect(new URL(calls[0]!).searchParams.has('referral_fee_bps')).toBe(false);
    expect(sim).toMatchObject({
      offerToken: 'GRAM',
      askToken: 'USDT',
      offerAmount: 10,
      offerUnits: '10000000000',
      askAmount: 7.4,
      askUnits: '7400000',
      minAskAmount: 7.3,
      minAskUnits: '7300000',
      swapRate: 0.74,
      priceImpactPct: 1.2,
      feePct: 0.3,
      feeUnits: '21000000',
      forwardGasNano: '150000000',
      estimatedGasTon: 0.08,
      routerMajorVersion: 2,
      routerMinorVersion: 1,
      ptonVersion: '2.1',
      slippagePct: 1,
    });
    expect(sim.routerAddress).toMatch(/^EQ/);
    expect(sim.poolAddress).toMatch(/^EQ/);
    expect(sim.simulatedAtSec).toBeGreaterThan(0);

    const withReferral = await simulateStonFiSwap({
      offerToken: 'GRAM',
      askToken: 'USDT',
      offerAmount: 10,
      slippagePct: 1,
      referralAddress: STONFI_TOKENS.USDT.address,
      referralBps: 100,
      fetchImpl,
    });
    const referralUrl = new URL(calls[calls.length - 1]!);
    expect(referralUrl.searchParams.get('referral_address')).toBe(STONFI_TOKENS.USDT.address);
    expect(referralUrl.searchParams.get('referral_fee_bps')).toBe('100');
    expect(withReferral.askAmount).toBe(7.4);

    const clampFetch = makeFetch((url) => {
      const body = makeBody({ offer_units: undefined });
      delete body.slippage_tolerance;
      const tolerance = Number(new URL(url).searchParams.get('slippage_tolerance'));
      body.min_ask_units = String(Math.floor(7400000 * (1 - tolerance)));
      return body;
    });
    const lowClamped = await simulateStonFiSwap({
      offerToken: 'GRAM',
      askToken: 'USDT',
      offerAmount: 10,
      slippagePct: 0,
      fetchImpl: clampFetch,
    });
    expect(lowClamped.slippagePct).toBe(0.1);
    expect(calls[calls.length - 1]).toContain('slippage_tolerance=0.001');
    const highClamped = await simulateStonFiSwap({
      offerToken: 'GRAM',
      askToken: 'USDT',
      offerAmount: 10,
      slippagePct: 99,
      fetchImpl: clampFetch,
    });
    expect(highClamped.slippagePct).toBe(15);
    expect(calls[calls.length - 1]).toContain('slippage_tolerance=0.15');

    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'GRAM',
        offerAmount: 1,
        fetchImpl,
      })
    ).rejects.toThrow(/different/);
    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 0,
        fetchImpl,
      })
    ).rejects.toThrow(/positive/);
    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 1,
        slippagePct: Number.NaN,
        fetchImpl,
      })
    ).rejects.toThrow(/slippagePct/);

    const badMinFetch = makeFetch(() => makeBody({ min_ask_units: '7500000' }));
    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        fetchImpl: badMinFetch,
      })
    ).rejects.toThrow(/min_ask_units/);
    const badRouterFetch = makeFetch(() =>
      makeBody({
        router: {
          major_version: 9,
          minor_version: 9,
          pton_master_address: OFFICIAL_V21_PTON,
          pton_version: '2.1',
        },
      })
    );
    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        fetchImpl: badRouterFetch,
      })
    ).rejects.toThrow(/Unsupported STON\.fi router version/);
  });

  it('stonfiClient hardening: rejects rogue router/pTON, excessive gas, sandwich minAsk and stale quotes', async () => {
    const OFFICIAL_V21_ROUTER = 'EQBjM7B2PKa82IPKrUFbMFaKeQDFGTMRnrvY1TmptC7Kxz7B';
    const OFFICIAL_V21_PTON = 'EQBnGWMCf3-FZZq1W4IWcWiGAc3PHuZ0_H-7sad2oY00o83S';
    const ROGUE_ADDRESS = STONFI_TOKENS.USDT.address;

    expect(OFFICIAL_STONFI_ROUTER_ALLOWLIST.size).toBe(51);
    expect(OFFICIAL_STONFI_PTON_ALLOWLIST.size).toBe(2);
    expect(
      OFFICIAL_STONFI_ROUTER_ALLOWLIST.has(
        Address.parse('EQB3ncyBUTjZUA5EnFKR5_EnOMI9V1tTEAAPaiU71gc4TiUt').toRawString()
      )
    ).toBe(true);
    expect(
      OFFICIAL_STONFI_ROUTER_ALLOWLIST.has(Address.parse(OFFICIAL_V21_ROUTER).toRawString())
    ).toBe(true);
    expect(
      OFFICIAL_STONFI_ROUTER_ALLOWLIST.has(Address.parse(ROGUE_ADDRESS).toRawString())
    ).toBe(false);
    expect([...OFFICIAL_STONFI_ROUTER_ALLOWLIST].every((a) => /^0:[0-9a-f]{64}$/.test(a))).toBe(
      true
    );
    expect([...OFFICIAL_STONFI_PTON_ALLOWLIST].every((a) => /^0:[0-9a-f]{64}$/.test(a))).toBe(
      true
    );

    const officialRouter = {
      major_version: 2,
      minor_version: 1,
      pton_master_address: OFFICIAL_V21_PTON,
      pton_version: '2.1',
    };
    const makeBody = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
      router_address: OFFICIAL_V21_ROUTER,
      router: officialRouter,
      pool_address: STONFI_TOKENS.tsTON.address,
      offer_address: STONFI_TOKENS.GRAM.address,
      ask_address: STONFI_TOKENS.USDT.address,
      offer_units: '10000000000',
      ask_units: '7400000',
      min_ask_units: '7300000',
      swap_rate: '0.74',
      price_impact: '0.012',
      fee_percent: '0.003',
      fee_units: '21000000',
      gas_params: {
        forward_gas: '150000000',
        estimated_gas_consumption: '80000000',
      },
      slippage_tolerance: '0.01',
      ...overrides,
    });
    const fetchWith = (body: Record<string, unknown>): typeof fetch =>
      (async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify(body),
      })) as unknown as typeof fetch;

    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        fetchImpl: fetchWith(makeBody({ router_address: ROGUE_ADDRESS })),
      })
    ).rejects.toThrow(/Untrusted STON\.fi router address.*allowlist/i);

    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        fetchImpl: fetchWith(
          makeBody({
            router: { ...officialRouter, pton_master_address: ROGUE_ADDRESS },
          })
        ),
      })
    ).rejects.toThrow(/Untrusted STON\.fi pTON master address.*allowlist/i);

    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        fetchImpl: fetchWith(
          makeBody({
            gas_params: {
              forward_gas: '999999999999999',
              estimated_gas_consumption: '80000000',
            },
          })
        ),
      })
    ).rejects.toThrow(/forward_gas.*MAX_FORWARD_GAS_NANO/i);

    await expect(
      simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        fetchImpl: fetchWith(makeBody({ min_ask_units: '1' })),
      })
    ).rejects.toThrow(/min_ask_units.*slippage floor/i);

    const baseSimulation: StonFiSwapSimulation = {
      offerToken: 'GRAM',
      askToken: 'USDT',
      offerAmount: 10,
      offerUnits: '10000000000',
      askAmount: 7.4,
      askUnits: '7400000',
      minAskAmount: 7.3,
      minAskUnits: '7300000',
      swapRate: 0.74,
      priceImpactPct: 1.2,
      feePct: 0.3,
      feeUnits: '21000000',
      forwardGasNano: '150000000',
      estimatedGasTon: 0.08,
      routerAddress: OFFICIAL_V21_ROUTER,
      routerMajorVersion: 2,
      routerMinorVersion: 1,
      ptonMasterAddress: OFFICIAL_V21_PTON,
      ptonVersion: '2.1',
      poolAddress: STONFI_TOKENS.tsTON.address,
      slippagePct: 1,
      simulatedAtSec: Math.floor(Date.now() / 1000),
    };
    const userWalletAddress = `0:${'11'.repeat(32)}`;

    await expect(
      buildStonFiSwapTx({
        simulation: {
          ...baseSimulation,
          simulatedAtSec: Math.floor(Date.now() / 1000) - 91,
        },
        userWalletAddress,
      })
    ).rejects.toThrow(/Stale STON\.fi swap quote.*90/i);

    await expect(
      buildStonFiSwapTx({
        simulation: { ...baseSimulation, routerAddress: ROGUE_ADDRESS },
        userWalletAddress,
      })
    ).rejects.toThrow(/Untrusted STON\.fi router address.*allowlist/i);

    await expect(
      buildStonFiSwapTx({
        simulation: { ...baseSimulation, ptonMasterAddress: ROGUE_ADDRESS },
        userWalletAddress,
      })
    ).rejects.toThrow(/Untrusted STON\.fi pTON master address.*allowlist/i);

    await expect(
      buildStonFiSwapTx({
        simulation: { ...baseSimulation, forwardGasNano: '999999999999999' },
        userWalletAddress,
      })
    ).rejects.toThrow(/MAX_FORWARD_GAS_NANO/i);

    await expect(
      buildStonFiSwapTx({
        simulation: { ...baseSimulation, minAskUnits: '1' },
        userWalletAddress,
      })
    ).rejects.toThrow(/slippage floor/i);

    await expect(
      buildStonFiSwapTx({
        simulation: { ...baseSimulation, offerUnits: '100000000000' },
        userWalletAddress,
      })
    ).rejects.toThrow(/offerUnits.*offerAmount/i);
  });

  it('format: display helpers rename native TON to GRAM without touching USDT/tsTON', () => {
    expect(displayTokenSymbol('TON')).toBe('GRAM');
    expect(displayTokenSymbol('USDT')).toBe('USDT');
    expect(displayTokenSymbol('tsTON')).toBe('tsTON');
    expect(displayPairLabel('TON', 'USDT')).toBe('GRAM/USDT');
    expect(displayPairLabel('tsTON', 'USDT')).toBe('tsTON/USDT');
    expect(displayPairLabel('tsTON', 'TON')).toBe('tsTON/GRAM');
    expect(displayTokenSubtitle('TON', 'USDT')).toBe('Gram · Tether USD');
    expect(displayTokenSubtitle('tsTON', 'USDT')).toBe('Tonstakers · Tether USD');
    expect(displayTokenSubtitle('tsTON', 'TON')).toBe('Tonstakers · Gram');
  });

  it('poolChart: drawPoolChart overlays liquidation inside range and tags below-range levels without squashing', () => {
    const series = makeSeries(6).map((point, i) => ({
      ...point,
      priceUsd: 5 + i * 0.01,
    }));
    const base: PoolChartDrawOptions = {
      width: 360,
      height: 200,
      series,
      metric: 'price',
      timeframe: '24h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };
    const baselineRec = createRecordingContext();
    const baseline = drawPoolChart(baselineRec.ctx, base);

    const insideRec = createRecordingContext();
    const inside = drawPoolChart(insideRec.ctx, {
      ...base,
      liquidationPrice: 5.02,
      liquidationLabel: 'Liquidation',
    });
    expect(inside.minVal).toBe(baseline.minVal);
    expect(inside.maxVal).toBe(baseline.maxVal);
    const coralStroke = insideRec.calls.strokes.find(
      (stroke) => stroke.strokeStyle === 'rgba(217, 135, 145, 0.78)'
    );
    expect(coralStroke).toBeDefined();
    expect(coralStroke!.dash).toEqual([4, 4]);
    expect(insideRec.calls.fillTexts).toContain('Liquidation');

    const belowRec = createRecordingContext();
    const below = drawPoolChart(belowRec.ctx, {
      ...base,
      liquidationPrice: 1,
      liquidationLabel: 'Liquidation',
    });
    expect(below.minVal).toBe(baseline.minVal);
    expect(below.maxVal).toBe(baseline.maxVal);
    expect(belowRec.calls.fillTexts).toContain('↓ Liquidation');
    expect(
      belowRec.calls.strokes.some(
        (stroke) => stroke.strokeStyle === 'rgba(217, 135, 145, 0.78)'
      )
    ).toBe(false);
    const pricePath = (rec: RecordingContext) =>
      rec.calls.strokes
        .find((stroke) => stroke.strokeStyle === '#f5f5f6')
        ?.path.filter((entry) => entry.type === 'move' || entry.type === 'line');
    expect(pricePath(belowRec)).toEqual(pricePath(baselineRec));
  });

  it('poolChart: English-only default renders liquidation label and chart text without Cyrillic', () => {
    const series = makeSeries(6).map((point, i) => ({
      ...point,
      priceUsd: 5 + i * 0.01,
    }));
    const rec = createRecordingContext();
    const options = {
      width: 360,
      height: 200,
      series,
      metric: 'price',
      timeframe: '24h',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
      liquidationPrice: 5.02,
    } as unknown as PoolChartDrawOptions;
    expect(options.lang).toBeUndefined();
    drawPoolChart(rec.ctx, options);
    const joined = rec.calls.fillTexts.join(' | ');
    expect(joined).not.toMatch(/[\u0400-\u04FF]/);
    expect(rec.calls.fillTexts.some((text) => text.startsWith('Liquidation'))).toBe(true);
  });

  it('kytClient H2: rejects allowed=true when riskLevel is unavailable or provider is disabled', () => {
    const base = {
      address: `0:${'a'.repeat(64)}`,
      allowed: true,
      riskLevel: 'low',
      categories: [],
      provider: 'gateway',
      screenedAt: 1_700_000_000,
      cached: false,
      reason: 'clear',
    };
    expect(parseKytScreenResponse(base).allowed).toBe(true);
    expect(() =>
      parseKytScreenResponse({ ...base, riskLevel: 'unavailable' })
    ).toThrow(/allowed=true contradicts/);
    expect(() =>
      parseKytScreenResponse({ ...base, provider: 'disabled' })
    ).toThrow(/allowed=true contradicts/);
  });

  it('appMain: avoids automatic live /history requests unless a pool-history metric is active', () => {
    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    const start = appMain.indexOf('function ensureRealPoolHistoryFor');
    expect(start).toBeGreaterThan(-1);
    const end = appMain.indexOf('\nfunction ', start + 1);
    const block = appMain.slice(start, end);
    expect(block).toContain("if (state.mode === 'demo') return;");
    expect(block).toContain("if (state.route !== 'trade') return;");
    expect(block).toContain("if (state.chartMetric !== 'tvl' && state.chartMetric !== 'apy') return;");
    // TVL/APY tabs must stay selectable in live mode; the history request is
    // lazy on user selection, never a deadlock that forces price forever.
    const tradeSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/tradeView.ts'),
      'utf8'
    );
    expect(tradeSrc).not.toContain('poolHistoryMetricsVisible');
    expect(tradeSrc).toContain("'chart-metric-tvl'");
    expect(tradeSrc).toContain("'chart-metric-apy'");
    expect(block).toContain("if (state.chartMetric !== 'tvl' && state.chartMetric !== 'apy') return;");
  });

  it('apiClient: fetchMarketHistory returns null gracefully on HTTP 404', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      calls.push(String(input));
      return {
        ok: false,
        status: 404,
        text: async () => JSON.stringify({ error: 'not_found' }),
      };
    }) as unknown as typeof fetch;
    const client = new AegisIndexerClient({
      baseUrl: 'http://127.0.0.1:8080',
      fetchFn: fetchImpl as unknown as any,
    });
    await expect(client.fetchMarketHistory(0, '7d')).resolves.toBeNull();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toContain('/api/v1/markets/0/history?timeframe=7d');
  });

  it('txBuilder L4: rejects oneClickDepositCol for wton_wrap on markets 1 and 2', () => {
    for (const marketId of [1, 2]) {
      expect(() =>
        buildTransaction({
          marketId,
          action: 'wton_wrap',
          oneClickDepositCol: true,
        } as any)
      ).toThrow(/oneClickDepositCol is only supported for Market 0/);
    }
  });
});

describe('Key recovery modal helpers & /history 404 caching', () => {
  it('recoveryModal codec: roundtrips encrypted keystore JSON through tinta-rk1 codes', () => {
    const keystore = {
      format: 'aegis-pq-keystore',
      version: 1,
      public: { root_hex: 'ab'.repeat(32) },
      crypto: { salt_b64: 'abc', iv_b64: 'def', ciphertext_b64: 'ghi', tag_b64: 'jkl' },
    };
    const json = JSON.stringify(keystore, null, 2);
    const code = encodeRecoveryCode(json);
    expect(code.startsWith(RECOVERY_CODE_PREFIX)).toBe(true);
    expect(code).not.toMatch(/[+/=]/);
    expect(decodeRecoveryCode(code)).toBe(JSON.stringify(keystore));
    // Whitespace inside pasted codes is ignored.
    expect(decodeRecoveryCode(`  ${code.slice(0, 12)}\n${code.slice(12)}  `)).toBe(
      JSON.stringify(keystore)
    );
    // Raw JSON fallback.
    expect(decodeRecoveryCode(json)).toBe(JSON.stringify(keystore));
  });

  it('recoveryModal codec: rejects malformed, non-UTF8 and wrong-shape payloads', () => {
    expect(decodeRecoveryCode('')).toBeNull();
    expect(decodeRecoveryCode('not-a-code')).toBeNull();
    expect(decodeRecoveryCode('tinta-rk1:')).toBeNull();
    expect(decodeRecoveryCode('tinta-rk1:!!!!')).toBeNull();
    expect(decodeRecoveryCode('{broken json')).toBeNull();
    expect(decodeRecoveryCode(JSON.stringify({ version: 1 }))).toBeNull();
    expect(decodeRecoveryCode(JSON.stringify({ version: 1, root_hex: '   ' }))).toBeNull();
    expect(decodeRecoveryCode(encodeRecoveryCode('not json'))).toBeNull();
    expect(
      decodeRecoveryCode(
        encodeRecoveryCode(JSON.stringify({ version: 1, public: { root_hex: 'aa' } }))
      )
    ).toBe(JSON.stringify({ version: 1, public: { root_hex: 'aa' } }));
    // Invalid UTF-8 bytes inside an otherwise valid base64url payload are rejected strictly.
    const badUtf8 = `tinta-rk1:${Buffer.from([0xff, 0xfe, 0xfd]).toString('base64url')}`;
    expect(decodeRecoveryCode(badUtf8)).toBeNull();
  });

  it('recoveryModal.ts builds DOM through textContent/attributes with zero innerHTML or .style. sinks', () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/recoveryModal.ts'),
      'utf8'
    );
    expect(src).not.toMatch(/innerHTML/i);
    expect(src).not.toMatch(/outerHTML/i);
    expect(src).not.toMatch(/insertAdjacentHTML/i);
    expect(src).not.toMatch(/\.style\./);
    expect(typeof buildRecoveryModal).toBe('function');
  });

  it('apiClient: does not cache transient /history 404 but caches 405/501 per base URL', async () => {
    clearUnsupportedHistoryBaseUrls();
    const calls: string[] = [];
    let historyStatus = 404;
    const fetchImpl = (async (input: unknown) => {
      calls.push(String(input));
      if (historyStatus === 404) {
        return {
          ok: false,
          status: 404,
          text: async () => JSON.stringify({ error: 'not_found' }),
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify([
            {
              timestampSec: 1766260000,
              tvlUsd: 1234,
              supplyAprPct: 4.5,
              borrowAprPct: 6.5,
              utilizationPct: 70,
            },
          ]),
      };
    }) as unknown as typeof fetch;
    const baseUrl = 'http://127.0.0.1:8191';
    const client = new AegisIndexerClient({
      baseUrl,
      fetchFn: fetchImpl as unknown as any,
    });
    await expect(client.fetchMarketHistory(0, '7d')).resolves.toBeNull();
    await expect(client.fetchMarketHistory(0, '7d')).resolves.toBeNull();
    expect(calls).toHaveLength(2);
    expect(calls[0]).toContain(`${baseUrl}/api/v1/markets/0/history?timeframe=7d`);

    // HTTP 404 is transient and NOT cached: when the endpoint recovers to 200,
    // the same client retries the network and returns parsed history.
    historyStatus = 200;
    const recovered = await client.fetchMarketHistory(0, '7d');
    expect(calls).toHaveLength(3);
    expect(recovered).toEqual([
      {
        timestampSec: 1766260000,
        tvlUsd: 1234,
        supplyAprPct: 4.5,
        borrowAprPct: 6.5,
        utilizationPct: 70,
      },
    ]);

    // A different base URL is tracked independently (405).
    const calls2: string[] = [];
    const fetch2 = (async (input: unknown) => {
      calls2.push(String(input));
      return {
        ok: false,
        status: 405,
        text: async () => JSON.stringify({ error: 'method_not_allowed' }),
      };
    }) as unknown as typeof fetch;
    const client2 = new AegisIndexerClient({
      baseUrl: 'http://127.0.0.1:8192',
      fetchFn: fetch2 as unknown as any,
    });
    await expect(client2.fetchMarketHistory(0, '7d')).resolves.toBeNull();
    await expect(client2.fetchMarketHistory(0, '7d')).resolves.toBeNull();
    await expect(client2.fetchMarketHistory(1, '30d')).resolves.toBeNull();
    expect(calls2).toHaveLength(1);

    // 501 is cached as well.
    const calls3: string[] = [];
    const fetch3 = (async (input: unknown) => {
      calls3.push(String(input));
      return {
        ok: false,
        status: 501,
        text: async () => JSON.stringify({ error: 'not_implemented' }),
      };
    }) as unknown as typeof fetch;
    const client3 = new AegisIndexerClient({
      baseUrl: 'http://127.0.0.1:8193',
      fetchFn: fetch3 as unknown as any,
    });
    await expect(client3.fetchMarketHistory(0, '7d')).resolves.toBeNull();
    await expect(client3.fetchMarketHistory(0, '7d')).resolves.toBeNull();
    expect(calls3).toHaveLength(1);

    clearUnsupportedHistoryBaseUrls();
    // After clearing, the cached 405 client hits the network again.
    await expect(client2.fetchMarketHistory(0, '7d')).resolves.toBeNull();
    expect(calls2).toHaveLength(2);
  });
});

describe('Network mismatch guards, pending collateral conversion & production defaults', () => {
  it('blocks mismatched wallet chains including null and blocks STON.fi swaps on Testnet', () => {
    expect(expectedChainForMode('mainnet')).toBe('-239');
    expect(expectedChainForMode('testnet')).toBe('-3');

    expect(isWalletChainMismatch('mainnet', '-3')).toBe(true);
    expect(isWalletChainMismatch('testnet', '-239')).toBe(true);
    expect(isWalletChainMismatch('mainnet', null)).toBe(true);
    expect(isWalletChainMismatch('testnet', null)).toBe(true);
    expect(isWalletChainMismatch('mainnet', '-239')).toBe(false);
    expect(isWalletChainMismatch('testnet', '-3')).toBe(false);
    expect(isWalletChainMismatch('demo', null)).toBe(false);

    expect(networkMismatchTargetMode('mainnet', '-3')).toBe('testnet');
    expect(networkMismatchTargetMode('testnet', '-239')).toBe('mainnet');
    expect(networkMismatchTargetMode('mainnet', null)).toBe('testnet');
    expect(networkMismatchTargetMode('testnet', null)).toBe('mainnet');

    expect(swapNetworkBlockReason('mainnet', '-3')).toBe('wallet_chain_mismatch');
    expect(swapNetworkBlockReason('mainnet', null)).toBe('wallet_chain_mismatch');
    expect(swapNetworkBlockReason('testnet', '-239')).toBe('testnet_unsupported');
    expect(swapNetworkBlockReason('testnet', '-3')).toBe('testnet_unsupported');
    expect(swapNetworkBlockReason('mainnet', '-239')).toBe('none');
    expect(swapNetworkBlockReason('demo', null)).toBe('none');
    expect(isSwapNetworkAllowed('mainnet', '-239')).toBe(true);
    expect(isSwapNetworkAllowed('mainnet', '-3')).toBe(false);
    expect(isSwapNetworkAllowed('testnet', '-3')).toBe(false);
    expect(isSwapNetworkAllowed('mainnet', null)).toBe(false);
  });

  it('resolveNetworkId keeps strict explicit expectedMode chains for legacy custom/local modes', () => {
    expect(
      resolveNetworkId({ mode: 'custom', expectedMode: 'testnet', onChainNetworkId: -239 })
    ).toBe(-3);
    expect(
      resolveNetworkId({ mode: 'custom', expectedMode: 'testnet', configuredNetworkId: -239 })
    ).toBe(-3);
    expect(
      resolveNetworkId({ mode: 'local', expectedMode: 'testnet', onChainNetworkId: -239 })
    ).toBe(-3);
    expect(
      resolveNetworkId({ mode: 'local', expectedMode: 'mainnet', onChainNetworkId: -3 })
    ).toBe(-239);
    expect(
      resolveNetworkId({ mode: 'custom', expectedMode: 'mainnet', configuredNetworkId: -3 })
    ).toBe(-239);
    expect(
      resolveNetworkId({ mode: 'custom', expectedMode: 'testnet', onChainNetworkId: -3 })
    ).toBe(-3);
    // Legacy callers without expectedMode keep accepting configured/on-chain ids.
    expect(resolveNetworkId({ mode: 'custom', onChainNetworkId: -3 })).toBe(-3);
    expect(resolveNetworkId({ mode: 'local', configuredNetworkId: -3 })).toBe(-3);
  });

  it('tonConnect chain helper blocks -3/-239 mismatches and missing wallet chains', () => {
    expect(isTonConnectChainMismatch({ connectedChain: '-3', expectedNetworkId: -239 })).toBe(true);
    expect(isTonConnectChainMismatch({ connectedChain: '-239', expectedNetworkId: -3 })).toBe(true);
    expect(isTonConnectChainMismatch({ connectedChain: null, expectedNetworkId: -239 })).toBe(true);
    expect(isTonConnectChainMismatch({ connectedChain: undefined, expectedNetworkId: -3 })).toBe(true);
    expect(isTonConnectChainMismatch({ connectedChain: '-239', expectedNetworkId: -239 })).toBe(false);
    expect(isTonConnectChainMismatch({ connectedChain: '-3', expectedNetworkId: -3 })).toBe(false);
  });

  it('legacy main.ts preserves network mode on custom URL and guards both TON Connect sends', () => {
    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const applyStart = main.indexOf('function applyCustomUrl');
    const applyEnd = main.indexOf('async function handleWatchAddress');
    expect(applyStart).toBeGreaterThan(-1);
    expect(applyEnd).toBeGreaterThan(applyStart);
    const applyFn = main.slice(applyStart, applyEnd);
    expect(applyFn).toContain("state.mode === 'mainnet' || state.mode === 'testnet'");
    expect(applyFn).toContain('resolveDefaultNetworkMode()');
    expect(applyFn).not.toContain("state.mode = 'custom'");

    const selectStart = main.indexOf('function selectMode');
    const selectFn = main.slice(selectStart, applyStart);
    expect(selectStart).toBeGreaterThan(-1);
    expect(selectFn).toContain('previousExplicitNetwork');
    expect(selectFn).not.toContain("state.mode = 'custom'");

    const sendStart = main.indexOf('async function handleTonConnectSend');
    const sendEnd = main.indexOf('function bytesToHexLowerLocal');
    const sendFn = main.slice(sendStart, sendEnd);
    expect(sendStart).toBeGreaterThan(-1);
    expect(sendFn).toContain('walletAdapter.connectedChain');
    expect(sendFn).toContain('isTonConnectChainMismatch');
    expect(sendFn).toContain('expectedNetworkId: currentNetworkId()');

    const migStart = main.indexOf('async function handleMigrationTonConnectSend');
    const migEnd = main.indexOf('function buildMigrationSectionElement');
    const migFn = main.slice(migStart, migEnd);
    expect(migStart).toBeGreaterThan(-1);
    expect(migFn).toContain('walletAdapter.connectedChain');
    expect(migFn).toContain('isTonConnectChainMismatch');
    expect(migFn).toContain('expectedNetworkId: currentNetworkId()');
  });

  it('legacy swapCtx demo history fails closed and landing notice uses frosted scrim', () => {
    const appMain = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/appMain.ts'), 'utf8');
    const swapStart = appMain.indexOf('function swapCtx');
    const swapEnd = appMain.indexOf('function settingsCtx');
    const swapFn = appMain.slice(swapStart, swapEnd);
    expect(swapStart).toBeGreaterThan(-1);
    expect(swapFn).toContain("state.mode === 'demo'");
    expect(swapFn).toContain('Promise.resolve(null)');

    const styles = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/styles.css'), 'utf8');
    const noticeStart = styles.indexOf('.registry-preview-notice {');
    const noticeEnd = styles.indexOf('.hero-registry-notice');
    const notice = styles.slice(noticeStart, noticeEnd);
    expect(noticeStart).toBeGreaterThan(-1);
    expect(notice).toContain('border: 1px solid rgba(255, 255, 255, 0.14);');
    expect(notice).toContain('background: rgba(10, 12, 16, 0.84);');
    expect(notice).toContain('backdrop-filter: blur(12px);');
    expect(notice).toContain('-webkit-backdrop-filter: blur(12px);');
    expect(notice).toContain('color: #c3c8d4');
  });

  it('executeSwap refuses Testnet and mismatched/null chains before sending any transaction', async () => {
    const makeCtx = (
      mode: 'mainnet' | 'testnet' | 'demo',
      connectedChain: string | null
    ): { ctx: SwapViewContext; sends: { count: number } } => {
      const state = createSwapViewState();
      const sends = { count: 0 };
      const ctx = {
        state,
        lang: () => 'en' as const,
        mode: () => mode,
        tr: (_ru: string, en: string) => en,
        livePrices: () => null,
        walletConnected: () => true,
        walletAddressRaw: () => `0:${'1'.repeat(64)}`,
        walletMode: () => 'tonconnect' as const,
        walletConnectedChain: () => connectedChain,
        walletSendTransaction: () => async () => {
          sends.count += 1;
          return { boc: 'boc' };
        },
        walletBalances: () => null,
        openWalletModal: () => undefined,
        refreshWalletBalances: async () => undefined,
        applyDemoSwap: () => ({ ok: true }),
        currentNetworkId: () => (mode === 'testnet' ? -3 : -239),
        showToast: () => undefined,
        rerender: () => undefined,
        fetchPriceHistory: async () => null,
      } as unknown as SwapViewContext;
      return { ctx, sends };
    };

    const testnetWalletOnMainnet = makeCtx('mainnet', '-3');
    const r1 = await executeSwap(testnetWalletOnMainnet.ctx);
    expect(r1.ok).toBe(false);
    expect(r1.blocked).toBe('chain');
    expect(testnetWalletOnMainnet.sends.count).toBe(0);

    const mainnetWalletOnTestnet = makeCtx('testnet', '-239');
    const r2 = await executeSwap(mainnetWalletOnTestnet.ctx);
    expect(r2.ok).toBe(false);
    expect(r2.blocked).toBe('testnet');
    expect(mainnetWalletOnTestnet.sends.count).toBe(0);

    const nullChain = makeCtx('mainnet', null);
    const r3 = await executeSwap(nullChain.ctx);
    expect(r3.ok).toBe(false);
    expect(r3.blocked).toBe('chain');
    expect(nullChain.sends.count).toBe(0);

    const swapOnTestnet = makeCtx('testnet', '-3');
    const r4 = await executeSwap(swapOnTestnet.ctx);
    expect(r4.ok).toBe(false);
    expect(r4.blocked).toBe('testnet');
    expect(r4.error).toBe('STON.fi swaps operate on Mainnet only');
    expect(swapOnTestnet.sends.count).toBe(0);
  });

  it('localLedger converts pendingWdCol shares to collateral assets and supports demo asset strings', () => {
    const pool = {
      colDecimals: 9,
      cTotal: '2450000000000',
      cShares: '2450000000000000000',
    };
    const base = {
      colTokens: 1500,
      debtLoanTokens: 4200,
      lltvPct: 77,
      colPriceUsd: 5,
      loanPriceUsd: 1,
    };
    const combined = computeLiquidationMetrics({ ...base, colTokens: 1650 });
    const fromShares = computeLiquidationMetrics({
      ...base,
      pendingWdCol: '150000000000000000',
      ...pool,
    });
    const fromDemoAssets = computeLiquidationMetrics({
      ...base,
      pendingWdCol: '150.0',
      ...pool,
    });
    expect(fromShares.healthFactor).toBeCloseTo(combined.healthFactor, 9);
    expect(fromDemoAssets.healthFactor).toBeCloseTo(combined.healthFactor, 9);
    expect(fromShares.liquidationPriceInLoan).toBeCloseTo(
      combined.liquidationPriceInLoan!,
      9
    );
    expect(resolvePendingWdColAssetsTokens({ pendingWdCol: '150.0', colDecimals: 9 })).toBe(150);
    expect(
      resolvePendingWdColAssetsUnits({ pendingWdCol: '150.0', colDecimals: 9 })
    ).toBe(150_000_000_000n);
  });

  it('settingsPanels actionApplyCustomUrl preserves selected network and never forces Mainnet', async () => {
    const holder = globalThis as { __VITE_DEFAULT_NETWORK__?: unknown };
    const had = Object.prototype.hasOwnProperty.call(holder, '__VITE_DEFAULT_NETWORK__');
    const previous = holder.__VITE_DEFAULT_NETWORK__;
    const globalHolder = globalThis as { fetch?: unknown };
    const hadFetch = Object.prototype.hasOwnProperty.call(globalHolder, 'fetch');
    const previousFetch = globalHolder.fetch;
    const fetchCalls: string[] = [];
    globalHolder.fetch = jest.fn(async (url: string) => {
      fetchCalls.push(String(url));
      return { ok: false, status: 503, text: async () => '{"error":"offline"}' };
    });
    const makeCtx = (mode: 'mainnet' | 'testnet' | 'demo', customUrl: string) =>
      ({
        state: {
          lang: 'en',
          mode,
          devModeUnlocked: true,
          demoSimulateUpgrade: false,
          healthState: 'loading',
          healthError: null,
          dataError: null,
          loading: false,
          livePrices: null,
          accountError: null,
          customUrl,
          client: null,
          registry: null,
          registryConfigured: null,
          registryError: null,
          health: null,
          unlockedKeystore: null,
          hasStoredKeystore: false,
          ksStatus: '',
          ksStatusKind: 'info',
          busy: null,
          wasmStatus: '',
          wasmReady: false,
          vaultLeftTab: 'key',
          vaultRightTab: 'devices',
          selectedSlot: 0,
          lastSign: null,
          signError: null,
          buildError: null,
          built: null,
          keystoreExportText: '',
          keystoreImportText: '',
          securityOracleTab: 'feed',
          kytScreening: null,
          kytWidgetResult: null,
          kytError: null,
          kytCheckInput: '',
          kytCheckNotice: null,
          kytCheckError: null,
          migrationMarketId: null,
          migrationStep1Asset: 'col',
          migrationStep1Amount: '100',
          migrationStep2Asset: 'col',
          migrationStep2Amount: '100',
          migrationStep1: null,
          migrationStep2: null,
          migrationError: null,
          recipientInput: '',
          userPositionAddressInput: '',
          userJettonWalletAddressInput: '',
          unlockedPassphrase: '',
          marketsResp: null,
          walletNotice: null,
          inlinePqPrompt: false,
          account: null,
          selectedMarketId: 0,
          lastTxSent: false,
          localTestApplied: false,
        },
        tr: (_ru: string, en: string) => en,
        rerender: () => undefined,
        devModeAvailable: () => true,
      }) as unknown as Parameters<typeof actionApplyCustomUrl>[0];
    try {
      delete holder.__VITE_DEFAULT_NETWORK__;
      const customUrl = 'https://custom-testnet.example';
      const testnetCtx = makeCtx('testnet', customUrl);
      actionApplyCustomUrl(testnetCtx);
      expect(testnetCtx.state.mode).toBe('testnet');
      expect(testnetCtx.state.client.baseUrl).toBe(customUrl);

      const mainnetCtx = makeCtx('mainnet', customUrl);
      actionApplyCustomUrl(mainnetCtx);
      expect(mainnetCtx.state.mode).toBe('mainnet');
      expect(mainnetCtx.state.client.baseUrl).toBe(customUrl);

      const demoCtx = makeCtx('demo', customUrl);
      actionApplyCustomUrl(demoCtx);
      expect(demoCtx.state.mode).toBe('testnet');
      expect(demoCtx.state.client.baseUrl).toBe(customUrl);

      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(fetchCalls.some((url) => url.startsWith(customUrl))).toBe(true);
    } finally {
      if (hadFetch) globalHolder.fetch = previousFetch;
      else delete globalHolder.fetch;
      if (had) holder.__VITE_DEFAULT_NETWORK__ = previous;
      else delete holder.__VITE_DEFAULT_NETWORK__;
    }
  });

  it('apiClient: resolves default network mode from __VITE_DEFAULT_NETWORK__ with safe Testnet fallback', () => {
    const holder = globalThis as { __VITE_DEFAULT_NETWORK__?: unknown };
    const had = Object.prototype.hasOwnProperty.call(holder, '__VITE_DEFAULT_NETWORK__');
    const previous = holder.__VITE_DEFAULT_NETWORK__;
    try {
      delete holder.__VITE_DEFAULT_NETWORK__;
      expect(getConfiguredDefaultNetwork()).toBeNull();
      expect(resolveDefaultNetworkMode()).toBe('testnet');

      holder.__VITE_DEFAULT_NETWORK__ = ' Testnet ';
      expect(getConfiguredDefaultNetwork()).toBe('testnet');
      expect(resolveDefaultNetworkMode()).toBe('testnet');

      holder.__VITE_DEFAULT_NETWORK__ = 'mainnet';
      expect(getConfiguredDefaultNetwork()).toBe('mainnet');
      expect(resolveDefaultNetworkMode()).toBe('mainnet');

      holder.__VITE_DEFAULT_NETWORK__ = 'bogus';
      expect(getConfiguredDefaultNetwork()).toBeNull();
      expect(resolveDefaultNetworkMode()).toBe('testnet');

      holder.__VITE_DEFAULT_NETWORK__ = 42;
      expect(resolveDefaultNetworkMode()).toBe('testnet');
    } finally {
      if (had) holder.__VITE_DEFAULT_NETWORK__ = previous;
      else delete holder.__VITE_DEFAULT_NETWORK__;
    }
  });

  it('apiClient: parseMarketHistoryResponse converts millisecond timestamps only above 1e12', () => {
    const base = { tvlUsd: 100, supplyAprPct: 1, borrowAprPct: 2, utilizationPct: 3 };
    const parsed = parseMarketHistoryResponse([
      { ...base, timestampSec: 1_700_000_000 },
      { ...base, timestampSec: 1_700_000_001_234 },
      // Seconds value in (1e11, 1e12] must not be divided by 1000.
      { ...base, timestampSec: 500_000_000_000 },
    ]);
    expect(parsed!.map((p) => p.timestampSec)).toEqual([
      1_700_000_000,
      1_700_000_001,
      500_000_000_000,
    ]);
  });

  it('apiClient resolveDefaultApiBaseUrl uses same-origin in production browsers and keeps local default for localhost/Node', () => {
    const originalEnv = process.env.NODE_ENV;
    const originalWindow = (globalThis as { window?: unknown }).window;
    try {
      process.env.NODE_ENV = 'production';
      (globalThis as { window?: unknown }).window = {
        location: {
          protocol: 'https:',
          hostname: 'app.tinta.inf-dev.org',
          origin: 'https://app.tinta.inf-dev.org',
        },
      };
      expect(resolveDefaultApiBaseUrl()).toBe('https://app.tinta.inf-dev.org');

      (globalThis as { window?: unknown }).window = {
        location: {
          protocol: 'http:',
          hostname: 'localhost',
          origin: 'http://localhost:5173',
        },
      };
      expect(resolveDefaultApiBaseUrl()).toBe(DEFAULT_LOCAL_API_BASE_URL);
      delete (globalThis as { window?: unknown }).window;
      expect(resolveDefaultApiBaseUrl()).toBe(DEFAULT_LOCAL_API_BASE_URL);
    } finally {
      process.env.NODE_ENV = originalEnv;
      if (originalWindow === undefined) {
        delete (globalThis as { window?: unknown }).window;
      } else {
        (globalThis as { window?: unknown }).window = originalWindow;
      }
    }
  });
});

describe('English-only UI lock (no RU/EN switcher, zero Cyrillic in default English UI)', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');
  const cyrillic = /[\u0400-\u04FF]/;

  it('locks index.html and app.html to English with zero Cyrillic static markup', () => {
    const landing = fs.readFileSync(path.join(tmaRoot, 'index.html'), 'utf8');
    const app = fs.readFileSync(path.join(tmaRoot, 'app.html'), 'utf8');
    expect(landing).toContain('<html lang="en">');
    expect(landing).toContain('<title>Tinta — Isolated Lending on TON</title>');
    expect(landing).toContain('<noscript>Tinta Protocol requires JavaScript to run.</noscript>');
    expect(landing).not.toMatch(cyrillic);
    expect(app).toContain('<html lang="en">');
    expect(app).toContain('<title>Tinta App — Lending & Swaps on TON</title>');
    expect(app).toContain('<noscript>Tinta App requires JavaScript to run.</noscript>');
    expect(app).not.toMatch(cyrillic);
  });

  it('removes the RU/EN language switcher from Landing, App and Settings', () => {
    const main = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    const appMain = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
    const settings = fs.readFileSync(path.join(tmaRoot, 'src/app/settingsPanels.ts'), 'utf8');
    for (const src of [main, appMain, settings]) {
      expect(src).not.toContain('langToggleBtn');
      expect(src).not.toContain('RU / EN');
      expect(src).not.toContain('toast_lang_');
    }
    expect(main).not.toMatch(/\blang:\s*'ru'/);
    expect(appMain).not.toMatch(/\blang:\s*'ru'/);
    expect(main).toContain("lang: 'en'");
    expect(appMain).toContain("lang: 'en'");
    expect(main).not.toMatch(/state\.lang\s*=/);
    expect(appMain).not.toMatch(/state\.lang\s*=/);
    const css = fs.readFileSync(path.join(tmaRoot, 'src/styles.css'), 'utf8')
      + fs.readFileSync(path.join(tmaRoot, 'src/app.css'), 'utf8');
    expect(css).not.toContain('langToggle');
  });

  it('hard-locks document language, titles and TON Connect UI language to English', () => {
    const main = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    const appMain = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
    const wallet = fs.readFileSync(path.join(tmaRoot, 'src/walletAdapter.ts'), 'utf8');
    expect(main).toContain("document.documentElement.lang = 'en'");
    expect(main).toContain("document.title = 'Tinta — Isolated Lending on TON'");
    expect(main).toContain("walletAdapter.setTonConnectUiLanguage('en')");
    expect(appMain).toContain("document.documentElement.lang = 'en'");
    expect(appMain).toContain("document.title = 'Tinta App — Lending & Swaps on TON'");
    expect(appMain).toContain("walletAdapter.setTonConnectUiLanguage('en')");
    expect(appMain).not.toContain('openOfficialTonConnectModal(state.lang)');
    expect(wallet).toContain("options.language ?? 'en'");
    expect(wallet).toContain("tonConnectUiLanguage: TonConnectUiLanguage = 'en'");
  });

  it('keeps English defaults for date/age helpers, chart timestamps, recovery modal and migration copy', () => {
    expect(formatAgeSec(30)).toBe('30s');
    expect(formatAgeSec(90)).toBe('1m');
    expect(formatAgeSec(7200)).toBe('2h');
    expect(formatAgeSec(172800)).toBe('2d');
    const past = Math.floor(new Date(2020, 11, 24, 12, 0, 0).getTime() / 1000);
    expect(formatTimeShort(past)).toBe('Dec 24');
    expect(formatTimeShort(past)).not.toMatch(cyrillic);
    expect(formatPoolTimestampLabel(past, '7d')).toBe('Dec 24');
    expect(formatPoolTimestampLabel(past, '1M')).toBe('Dec 24');
    expect(formatPoolTimestampLabel(past, '1y')).toBe('Dec 2020');
    expect(formatPoolTimestampLabel(past, '7d')).not.toMatch(cyrillic);
    expect(formatMigrationDeadlineRemaining(past + 7500, past * 1000)).toBe('2h 5m remaining');
    const recoverySrc = fs.readFileSync(
      path.join(tmaRoot, 'src/app/recoveryModal.ts'),
      'utf8'
    );
    expect(recoverySrc).toContain("props.lang === 'ru' ? ru : en");
    expect(recoverySrc).not.toContain("props.lang === 'en' ? en : ru");
    expect(recoverySrc).not.toContain('langToggle');
  });

  it('ships no .js files under src/tma/src and keeps CSS braces balanced', () => {
    const walk = (dir: string): string[] => {
      const out: string[] = [];
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) out.push(...walk(full));
        else out.push(full);
      }
      return out;
    };
    const jsFiles = walk(path.join(tmaRoot, 'src')).filter((file) => file.endsWith('.js'));
    expect(jsFiles).toEqual([]);
    for (const cssName of ['styles.css', 'app.css']) {
      const css = fs.readFileSync(path.join(tmaRoot, 'src', cssName), 'utf8');
      const opens = (css.match(/\{/g) ?? []).length;
      const closes = (css.match(/\}/g) ?? []).length;
      expect(opens).toBe(closes);
    }
  });
});

describe('Blind review #25c fixes: origins, legal pages, preview status, dilution & UI polish', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');
  const cyrillic = /[\u0400-\u04FF]/;

  it('resolves the testnet API to same-origin in production browsers and loopback for localhost/Node', () => {
    const originalEnv = process.env.NODE_ENV;
    const originalWindow = (globalThis as { window?: unknown }).window;
    try {
      process.env.NODE_ENV = 'production';
      (globalThis as { window?: unknown }).window = {
        location: {
          protocol: 'https:',
          hostname: 'app-tinta.inf-dev.org',
          origin: 'https://app-tinta.inf-dev.org',
        },
      };
      expect(resolveTestnetApiBaseUrl()).toBe('https://app-tinta.inf-dev.org');

      (globalThis as { window?: unknown }).window = {
        location: {
          protocol: 'http:',
          hostname: 'localhost',
          origin: 'http://localhost:5173',
        },
      };
      expect(resolveTestnetApiBaseUrl()).toBe(DEFAULT_LOCAL_API_BASE_URL);

      delete (globalThis as { window?: unknown }).window;
      expect(resolveTestnetApiBaseUrl()).toBe(DEFAULT_LOCAL_API_BASE_URL);
    } finally {
      process.env.NODE_ENV = originalEnv;
      if (originalWindow === undefined) {
        delete (globalThis as { window?: unknown }).window;
      } else {
        (globalThis as { window?: unknown }).window = originalWindow;
      }
    }
  });

  it('distinguishes {configured:false} preview indexers from configured/legacy ones', async () => {
    const unconfigured = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () =>
        ({
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              configured: false,
              protocolVersion: 0,
              minClientVersion: 0,
              guardianAddr: null,
              oracleAddr: null,
              wtonMasterAddr: null,
              entryCount: 0,
              markets: [],
            }),
        }) as unknown as any,
    });
    await expect(unconfigured.fetchRegistryStatus()).resolves.toEqual({
      configured: false,
      registry: null,
    });
    await expect(loadRegistryStatus(unconfigured)).resolves.toEqual({
      configured: false,
      registry: null,
    });
    await expect(unconfigured.fetchRegistry()).resolves.toBeNull();

    const legacy = new AegisIndexerClient({
      baseUrl: 'https://indexer.example.com',
      fetchFn: async () =>
        ({ ok: false, status: 404, text: async () => '{"error":"not_found"}' }) as unknown as any,
    });
    await expect(legacy.fetchRegistryStatus()).resolves.toEqual({
      configured: null,
      registry: null,
    });
    await expect(loadRegistryStatus(legacy)).resolves.toEqual({
      configured: null,
      registry: null,
    });

    const demo = createIndexerClient({ mode: 'demo' });
    const demoStatus = await loadRegistryStatus(demo);
    expect(demoStatus.configured).toBe(true);
    expect(demoStatus.registry).toEqual(DEMO_REGISTRY);
  });

  it('shows Preview · Pre-Audit only for configured:false and builds real explorer links for configured registries', () => {
    expect(PREVIEW_BADGE_LABEL).toBe('Preview · Pre-Audit');
    expect(PREVIEW_CAPTION).toBe(
      'Simulated pool liquidity · Contracts pending Testnet deployment'
    );
    expect(MARKETS_OFFLINE_LABEL).toBe('Indexer API unavailable');
    expect(isPreviewRegistry(false)).toBe(true);
    expect(isPreviewRegistry(true)).toBe(false);
    expect(isPreviewRegistry(null)).toBe(false);
    expect(shouldShowRegistryExplorer(true, 'testnet', DEMO_REGISTRY)).toBe(true);
    expect(shouldShowRegistryExplorer(false, 'mainnet', DEMO_REGISTRY)).toBe(false);
    expect(shouldShowRegistryExplorer(true, 'demo', DEMO_REGISTRY)).toBe(false);
    expect(explorerNetworkForMode('testnet')).toBe('testnet');
    expect(explorerNetworkForMode('mainnet')).toBe('mainnet');
    expect(explorerNetworkForMode('local')).toBe('mainnet');
    expect(tonExplorerAddressUrl('0:' + '11'.repeat(32), 'testnet')).toBe(
      `https://testnet.tonviewer.com/0:${'11'.repeat(32)}`
    );
    expect(tonExplorerAddressUrl('0:' + '22'.repeat(32), 'mainnet')).toBe(
      `https://tonviewer.com/0:${'22'.repeat(32)}`
    );
    expect(tonExplorerAddressUrl('', 'mainnet')).toBeNull();

    const testnetLinks = buildRegistryExplorerLinks(DEMO_REGISTRY, 'testnet');
    expect(testnetLinks.length).toBeGreaterThanOrEqual(6);
    expect(testnetLinks.every((link) => link.url.startsWith('https://testnet.tonviewer.com/'))).toBe(
      true
    );
    expect(testnetLinks.map((link) => link.label)).toEqual(
      expect.arrayContaining([
        'ProtocolRegistry guardian',
        'Oracle relay',
        'wTON master',
        'Market #0 pool',
      ])
    );
    const mainnetLinks = buildRegistryExplorerLinks(DEMO_REGISTRY, 'mainnet');
    expect(mainnetLinks.every((link) => link.url.startsWith('https://tonviewer.com/'))).toBe(
      true
    );

    expect(isIndexerUnavailable({ dataError: 'Failed to query indexer' })).toBe(true);
    expect(isIndexerUnavailable({ healthState: 'error' })).toBe(true);
    expect(isIndexerUnavailable({ dataError: null, healthState: 'ok' })).toBe(false);
    expect(isIndexerUnavailable({ dataError: null, healthState: 'loading' })).toBe(false);
  });

  it('Quick Yield projects post-deposit diluted APR for large deposits', () => {
    expect(DILUTED_APR_NOTE).toBe('Diluted APR at post-deposit utilization');
    const market = DEMO_MARKETS[0];
    const metrics = computeMarketMetrics(market);

    const small = projectQuickYield(market, metrics, 1_000);
    expect(small.diluted).toBe(false);
    expect(Math.abs(small.supplyAprPct - metrics.supplyAprPct)).toBeLessThan(0.05);
    expect(small.postDepositUtilizationPct).toBeCloseTo(metrics.utilizationPct, 1);
    expect(small.yearlyTokens).toBeCloseTo(1_000 * (small.supplyAprPct / 100), 9);

    const large = projectQuickYield(market, metrics, 123_456_789);
    expect(large.diluted).toBe(true);
    expect(large.postDepositUtilizationPct).toBeLessThan(2);
    expect(large.supplyAprPct).toBeLessThan(small.supplyAprPct * 0.1);
    expect(large.yearlyTokens).toBeGreaterThan(0);
    expect(large.yearlyUsd).toBeCloseTo(
      large.yearlyTokens * metrics.oracleLoanPriceUsd,
      9
    );
    expect(large.suppliedTokens).toBeCloseTo(2_450_000, 3);
    expect(large.borrowedTokens).toBeCloseTo(1_820_000, 3);

    // Initial Quick Yield card render must display post-deposit diluted
    // utilization (not the live pre-deposit utilization) for large amounts.
    const displayedLargeUtil =
      123_456_789 > 0 ? large.postDepositUtilizationPct : metrics.utilizationPct;
    expect(displayedLargeUtil).toBe(large.postDepositUtilizationPct);
    expect(displayedLargeUtil).toBeLessThan(2);
    expect(displayedLargeUtil).not.toBeCloseTo(metrics.utilizationPct, 1);

    const main = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    const cardStart = main.indexOf('function buildQuickYieldCard');
    const cardEnd = main.indexOf('function heroApiStatus');
    const cardFn = main.slice(cardStart, cardEnd);
    expect(cardStart).toBeGreaterThan(-1);
    expect(cardEnd).toBeGreaterThan(cardStart);
    expect(cardFn).toContain('const displayedUtilPct =');
    expect(cardFn).toContain(
      'amt > 0 ? projection.postDepositUtilizationPct : metrics.utilizationPct'
    );
    expect(cardFn).toContain('`${displayedUtilPct.toFixed(1)}%`');
    expect(cardFn).toContain('progressBar(displayedUtilPct, 100');
  });

  it('enforces the 8-character minimum on UI keystore creation only', () => {
    expect(MIN_KEYSTORE_PASSWORD_LENGTH).toBe(8);
    expect(PASSWORD_TOO_SHORT_ERROR).toBe('Password must be at least 8 characters');
    expect(newKeystorePasswordError('short')).toBe('Password must be at least 8 characters');
    expect(newKeystorePasswordError('12345678')).toBeNull();
    expect(newKeystorePasswordError('')).toBe('Enter a password (never persisted to storage).');

    const tradeView = fs.readFileSync(
      path.join(tmaRoot, 'src/app/tradeView.ts'),
      'utf8'
    );
    const settings = fs.readFileSync(
      path.join(tmaRoot, 'src/app/settingsPanels.ts'),
      'utf8'
    );
    expect(tradeView).toContain('newKeystorePasswordError');
    expect(settings).toContain('newKeystorePasswordError');
    expect(tradeView).toContain("if (mode === 'create')");
    expect(tradeView).toContain('vault_ks_password_too_short');
    expect(settings).toContain('actionCreateEncryptedKeystore');

    // Low-level API stays unchanged for existing test/keystore compatibility.
    const pq = fs.readFileSync(path.join(tmaRoot, 'src/pqKeystore.ts'), 'utf8');
    expect(pq).not.toContain('Password must be at least 8 characters');
    expect(pq).not.toContain('MIN_KEYSTORE_PASSWORD_LENGTH');
  });

  it('ships real CSP-safe legal pages and syncs manifest URLs', () => {
    const termsPath = path.join(tmaRoot, 'public/terms-of-use.html');
    const privacyPath = path.join(tmaRoot, 'public/privacy-policy.html');
    const legalCssPath = path.join(tmaRoot, 'public/legal.css');
    expect(fs.existsSync(termsPath)).toBe(true);
    expect(fs.existsSync(privacyPath)).toBe(true);
    expect(fs.existsSync(legalCssPath)).toBe(true);
    const terms = fs.readFileSync(termsPath, 'utf8');
    const privacy = fs.readFileSync(privacyPath, 'utf8');
    for (const html of [terms, privacy]) {
      expect(html).toContain('<html lang="en">');
      expect(html).not.toMatch(cyrillic);
      expect(html.toLowerCase()).not.toContain('<script');
      expect(html.toLowerCase()).not.toContain('<style');
      expect(html).not.toMatch(/\son[a-z][a-z0-9_-]*\s*=/i);
      expect(html).toContain('https://tinta.inf-dev.org/');
      expect(html).toContain('./legal.css');
    }
    expect(terms).toContain('Non-custodial open-source software');
    expect(terms).toContain('MIT License');
    expect(terms).toContain('pre-audit');
    expect(terms).toContain('No warranties');
    expect(terms).toContain('./privacy-policy.html');
    expect(privacy).toContain('Zero analytics and zero trackers');
    expect(privacy).toContain('Local browser-encrypted PQ keystore');
    expect(privacy).toContain('TonAPI');
    expect(privacy).toContain('STON.fi');
    expect(privacy).toContain('DeFiLlama');
    expect(privacy).toContain('tinta@inf-dev.org');
    expect(privacy).toContain('./terms-of-use.html');

    const manifest = JSON.parse(
      fs.readFileSync(path.join(tmaRoot, 'public/tonconnect-manifest.json'), 'utf8')
    );
    expect(manifest.termsOfUseUrl).toBe('https://tinta.inf-dev.org/terms-of-use.html');
    expect(manifest.privacyPolicyUrl).toBe('https://tinta.inf-dev.org/privacy-policy.html');

    const main = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    expect(main).toContain('https://github.com/tinta-protocol/tinta/tree/main/spec');
    expect(main).toContain('https://github.com/tinta-protocol/tinta/tree/main/formal');
    expect(main).toContain('https://github.com/tinta-protocol/tinta/blob/main/spec/04-full-pq-wotsc256.md');
    expect(main).toContain('https://app-tinta.inf-dev.org/#${subRoute}');
    expect(main).not.toContain('Repository will open at public release');
    expect(main).toContain('Diluted APR at post-deposit utilization');
    expect(main).toContain('heroDilutedNote');
    expect(main).toContain('registryConfigured');
  });

  it('fixes offline markets, dev-only advanced text, KYT/oracle duplicates and clearer labels', () => {
    const markets = fs.readFileSync(
      path.join(tmaRoot, 'src/app/marketsView.ts'),
      'utf8'
    );
    expect(markets).toContain('Indexer API unavailable');
    expect(markets).toContain('Retry');
    expect(markets).toContain('isIndexerUnavailable');
    expect(markets).toContain('onRetryMarkets');
    expect(markets).toContain('7D Price');
    expect(markets).not.toContain('7D Trend');

    const i18n = fs.readFileSync(path.join(tmaRoot, 'src/app/i18n.ts'), 'utf8');
    expect(i18n).toContain("th_trend_7d: '7d price'");
    expect(i18n).not.toContain("th_trend_7d: '7d trend'");

    const trade = fs.readFileSync(path.join(tmaRoot, 'src/app/tradeView.ts'), 'utf8');
    expect(trade).toContain('(24h)');
    expect(trade).toContain('devModeAvailable');
    expect(trade).toContain('devMode || guardUsed');
    expect(trade).toContain("devMode ? ctx.t('modal_pool_hint') : undefined");
    expect(trade).toContain("devMode ? ctx.t('modal_userpos_hint') : undefined");
    expect(trade).toContain('Resolved automatically from indexer');
    expect(trade).toContain('newKeystorePasswordError');
    expect(trade).toContain('ticker-contract-link');
    expect(trade).toContain('ticker-preview-badge');

    const settings = fs.readFileSync(
      path.join(tmaRoot, 'src/app/settingsPanels.ts'),
      'utf8'
    );
    expect(settings).toContain('displayedHints');
    expect(settings).toContain('seenMarketIds');
    expect(settings).toContain('uniqueLines');
    expect(settings).toContain('oracleFeedGeneration');
    expect(settings).toContain('validateTonAddress(raw)');
    expect(settings.indexOf('validateTonAddress(raw)')).toBeLessThan(
      settings.indexOf('runKytGatedAction(')
    );

    const appMain = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
    expect(appMain).toContain('https://tinta.inf-dev.org/');
    expect(appMain).toContain("window.location.hostname === 'app-tinta.inf-dev.org'");
    expect(appMain).toContain("registryConfigured === false");
    expect(appMain).toContain('onRetryMarkets');
    expect(appMain).toContain('devModeAvailable: canUseDevMode');

    const styles = fs.readFileSync(path.join(tmaRoot, 'src/styles.css'), 'utf8');
    expect(styles).toMatch(/\.rate-ticker-item\s*\{[^}]*flex-wrap:\s*nowrap/s);
  });
});

describe('Wave-6 regressions', () => {
  const wave6Owner = new Address(0, Buffer.from('55'.repeat(32), 'hex'));
  const wave6Pool = new Address(0, Buffer.from('61'.repeat(32), 'hex'));
  const wave6Wton = new Address(0, Buffer.from('62'.repeat(32), 'hex'));
  const wave6RealTestnet = 'EQAl4KTNCKtuWqXYWKLmdhA65B2LYaOrdYuasC2wx1DxQY_J';

  it('isPlaceholderAddress rejects empty/zero/demo placeholders and accepts real testnet addresses', () => {
    for (const bad of [
      null,
      undefined,
      '',
      '   ',
      'not-a-ton-address',
      `0:${'0'.repeat(64)}`,
      `0:${'b0'.repeat(32)}`,
      `0:${'aa'.repeat(32)}`,
      `0:${'cc'.repeat(32)}`,
      getDefaultPoolAddress(0).toRawString(),
      getDefaultUserPositionAddress(0).toRawString(),
    ]) {
      expect(isPlaceholderAddress(bad)).toBe(true);
    }
    expect(isPlaceholderAddress(wave6RealTestnet)).toBe(false);
    expect(isPlaceholderAddress(canonicalizeTonAddress(wave6RealTestnet).raw)).toBe(false);
  });

  it('buildPosInitTx matches the exact OP_POS_INIT cell layout and rejects placeholders/heights', () => {
    const xmssRootHex = '11'.repeat(32);
    const pkSeedHex = '22'.repeat(32);
    const backupHex = '33'.repeat(32);
    const opId = 0x0102030405060708n;
    const height = 12;
    const networkId = -3;
    const userPos = new Address(0, Buffer.from('91'.repeat(32), 'hex'));
    const built = buildPosInitTx({
      userPositionAddress: userPos,
      opId,
      xmssRootHex,
      pkSeedHex,
      height,
      networkId,
      tep911BackupHashHex: backupHex,
    });
    expect(OP_POS_INIT).toBe(0xae100001);
    const expected = beginCell()
      .storeUint(OP_POS_INIT, 32)
      .storeUint(opId, 64)
      .storeUint(BigInt(`0x${xmssRootHex}`), 256)
      .storeUint(BigInt(`0x${pkSeedHex}`), 256)
      .storeUint(height, 8)
      .storeInt(networkId, 32)
      .storeUint(BigInt(`0x${backupHex}`), 256)
      .endCell();
    expect(built.payloadCell.equals(expected)).toBe(true);
    const slice = built.payloadCell.beginParse();
    expect(slice.loadUint(32)).toBe(OP_POS_INIT);
    expect(slice.loadUintBig(64)).toBe(opId);
    expect(slice.loadUintBig(256)).toBe(BigInt(`0x${xmssRootHex}`));
    expect(slice.loadUintBig(256)).toBe(BigInt(`0x${pkSeedHex}`));
    expect(slice.loadUint(8)).toBe(height);
    expect(slice.loadInt(32)).toBe(networkId);
    expect(slice.loadUintBig(256)).toBe(BigInt(`0x${backupHex}`));
    expect(slice.remainingBits).toBe(0);
    expect(slice.remainingRefs).toBe(0);
    expect(built.destinationAddress).toBe(
      userPos.toString({ bounceable: true, urlSafe: true })
    );
    expect(built.payloadBocBase64).toBe(built.payloadCell.toBoc().toString('base64'));

    // Optional backup hash defaults to zero; a real deployed testnet address works.
    const noBackup = buildPosInitTx({
      userPositionAddress: wave6RealTestnet,
      opId: 7n,
      xmssRootHex,
      pkSeedHex,
      height: 2,
      networkId: -239,
      tep911BackupHashHex: null,
    });
    const noBackupSlice = noBackup.payloadCell.beginParse();
    expect(noBackupSlice.loadUint(32)).toBe(OP_POS_INIT);
    expect(noBackupSlice.loadUintBig(64)).toBe(7n);
    expect(noBackupSlice.loadUintBig(256)).toBe(BigInt(`0x${xmssRootHex}`));
    expect(noBackupSlice.loadUintBig(256)).toBe(BigInt(`0x${pkSeedHex}`));
    expect(noBackupSlice.loadUint(8)).toBe(2);
    expect(noBackupSlice.loadInt(32)).toBe(-239);
    expect(noBackupSlice.loadUintBig(256)).toBe(0n);
    expect(noBackupSlice.remainingBits).toBe(0);

    for (const badAddress of [
      '',
      `0:${'0'.repeat(64)}`,
      `0:${'b0'.repeat(32)}`,
      getDefaultUserPositionAddress(0).toRawString(),
    ]) {
      expect(() =>
        buildPosInitTx({
          userPositionAddress: badAddress,
          opId,
          xmssRootHex,
          pkSeedHex,
          height,
          networkId,
        })
      ).toThrow(/empty|placeholder|real deployed/i);
    }
    for (const badHeight of [1, 17, 0, 2.5]) {
      expect(() =>
        buildPosInitTx({
          userPositionAddress: userPos,
          opId,
          xmssRootHex,
          pkSeedHex,
          height: badHeight,
          networkId,
        })
      ).toThrow(/height/);
    }
  });

  it('wton_wrap breakdown uses 9-decimal GRAM on Market 0 deposit_col and Market 2 supply/repay', () => {
    const amount = 1_000_000_000n;
    const amountRow = (built: ReturnType<typeof buildTransaction>): string => {
      const row = built.breakdown.find((item) => item.label === 'Amount');
      expect(row).toBeDefined();
      return row!.value;
    };
    const market0 = buildTransaction({
      marketId: 0,
      action: 'wton_wrap',
      opId: 1n,
      amount,
      owner: wave6Owner,
      recipient: wave6Owner,
      poolAddress: wave6Pool,
      wtonMasterAddress: wave6Wton,
      oneClickWtonSubOp: 'deposit_col',
    });
    expect(market0.oneClickWtonSubOp).toBe('deposit_col');
    expect(amountRow(market0)).toBe('1 GRAM (1000000000 base units)');
    expect(amountRow(market0)).not.toContain('1,000 GRAM');
    expect(amountRow(market0)).not.toContain('1000 GRAM');
    for (const subOp of ['supply', 'repay'] as const) {
      const built = buildTransaction({
        marketId: 2,
        action: 'wton_wrap',
        opId: 2n,
        amount,
        owner: wave6Owner,
        recipient: wave6Owner,
        poolAddress: wave6Pool,
        wtonMasterAddress: wave6Wton,
        oneClickWtonSubOp: subOp,
      });
      expect(built.oneClickWtonSubOp).toBe(subOp);
      expect(amountRow(built)).toBe('1 GRAM (1000000000 base units)');
      expect(amountRow(built)).not.toContain('tsTON');
      expect(amountRow(built)).not.toContain('1,000 GRAM');
    }
  });

  it('localLedger emergency_exit respects exitIsCol for available balance and applied state', () => {
    const market = { marketId: 0, colSymbol: 'TON', loanSymbol: 'USDT', lltvPct: 77 };
    const position = { colTokens: 2, supTokens: 3, debtTokens: 0 };
    const balances = { ton: 1, usdt: 1, tston: 1 };
    const colAvail = getAvailableActionBalance({
      balances,
      position,
      market,
      action: 'emergency_exit',
      exitIsCol: true,
      colPriceUsd: 5,
      loanPriceUsd: 1,
    });
    expect(colAvail.amount).toBe(2);
    expect(colAvail.symbol).toBe('TON');
    const supAvail = getAvailableActionBalance({
      balances,
      position,
      market,
      action: 'emergency_exit',
      exitIsCol: false,
      colPriceUsd: 5,
      loanPriceUsd: 1,
    });
    expect(supAvail.amount).toBe(3);
    expect(supAvail.symbol).toBe('USDT');

    const base = createInitialLocalTestLedger();
    const ledger = {
      ...base,
      ton: 5,
      usdt: 7,
      tston: 0,
      positions: {
        ...base.positions,
        0: {
          marketId: 0,
          colTokens: 2,
          supTokens: 3,
          debtTokens: 0,
          refundLoanTokens: 0,
          refundColTokens: 0,
        },
      },
    };
    const colExit = applyLocalTestAction(ledger, {
      market,
      action: 'emergency_exit',
      amount: 0,
      colPriceUsd: 5,
      loanPriceUsd: 1,
      exitIsCol: true,
    });
    expect(colExit.ok).toBe(true);
    expect(colExit.nextState.positions[0].colTokens).toBe(0);
    expect(colExit.nextState.positions[0].supTokens).toBe(3);
    expect(colExit.nextState.ton).toBe(7);
    expect(colExit.nextState.usdt).toBe(7);
    expect(colExit.flowUsdDelta).toBeCloseTo(-10, 9);

    const supExit = applyLocalTestAction(ledger, {
      market,
      action: 'emergency_exit',
      amount: 0,
      colPriceUsd: 5,
      loanPriceUsd: 1,
      exitIsCol: false,
    });
    expect(supExit.ok).toBe(true);
    expect(supExit.nextState.positions[0].colTokens).toBe(2);
    expect(supExit.nextState.positions[0].supTokens).toBe(0);
    expect(supExit.nextState.ton).toBe(5);
    expect(supExit.nextState.usdt).toBe(10);
    expect(supExit.flowUsdDelta).toBeCloseTo(-3, 9);

    // appMain tradeCtx wrapper forwards the 6th exitIsCol argument to the ledger.
    const appMainSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    expect(appMainSrc).toContain(
      'applyLocalTestAction: (market, action, amount, colPriceUsd, loanPriceUsd, exitIsCol) =>'
    );
    expect(appMainSrc).toContain('...(exitIsCol !== undefined ? { exitIsCol } : {}),');
  });

  it('migrationPanel: repay exit forwards jetton routing metadata and requires no PQ signature', () => {
    const registryMarket = DEMO_REGISTRY_UPGRADE.markets[0]!;
    const explicitWallet = new Address(0, Buffer.from('77'.repeat(32), 'hex'));
    const withExplicit = buildMigrationStep1ExitTx({
      registryMarket,
      asset: 'repay',
      opId: 10n,
      amount: 5_000_000n,
      owner: wave6Owner,
      recipient: wave6Owner,
      userJettonWalletAddress: explicitWallet,
    });
    expect(withExplicit.tx.action).toBe('repay');
    expect(withExplicit.tx.requiresPqSignature).toBe(false);
    expect(withExplicit.tx.userJettonWalletAddress?.equals(explicitWallet)).toBe(true);
    expect(withExplicit.tx.destinationAddress?.equals(explicitWallet)).toBe(true);
    expect(withExplicit.tx.poolAddress?.toRawString()).toBe(registryMarket.sunsetPoolAddr);

    const walletCode = beginCell().storeUint(0x1234abcd, 32).endCell();
    const master = new Address(0, Buffer.from('88'.repeat(32), 'hex'));
    const withMetadata = buildMigrationStep1ExitTx({
      registryMarket,
      asset: 'repay',
      opId: 11n,
      amount: 5_000_000n,
      owner: wave6Owner,
      recipient: wave6Owner,
      jettonMasterAddress: master,
      jettonWalletCode: walletCode,
      jettonLayout: 0,
      jettonHasSilentBounceFlag: true,
    });
    const expectedWallet = deriveUserJettonWalletAddress({
      owner: wave6Owner,
      master,
      walletCode,
      layout: 0,
      hasSilentBounceFlag: true,
    });
    expect(withMetadata.tx.requiresPqSignature).toBe(false);
    expect(withMetadata.tx.userJettonWalletAddress?.equals(expectedWallet)).toBe(true);
    expect(withMetadata.tx.destinationAddress?.equals(expectedWallet)).toBe(true);
  });

  it('migrationPanel: step1Sent/step2Sent disable Send buttons and show awaiting confirmation', () => {
    class FakeTextNode {
      constructor(readonly text: string) {}
    }
    class FakeElementNode {
      id = '';
      className = '';
      textContent = '';
      disabled = false;
      type = '';
      htmlFor = '';
      value = '';
      children: Array<FakeElementNode | FakeTextNode | string> = [];
      constructor(readonly tagName: string) {}
      append(...children: Array<FakeElementNode | FakeTextNode | string>): void {
        this.children.push(...children);
      }
      appendChild(child: FakeElementNode | FakeTextNode | string): unknown {
        this.children.push(child);
        return child;
      }
      addEventListener(_type: string, _fn: () => void): void {}
      setAttribute(): void {}
    }
    const previousDocument = (globalThis as { document?: unknown }).document;
    (globalThis as { document?: unknown }).document = {
      createElement: (tag: string) => new FakeElementNode(tag),
      createTextNode: (text: string) => new FakeTextNode(text),
    };
    try {
      const market = DEMO_REGISTRY_UPGRADE.markets[0]!;
      const step1Result = buildMigrationStep1ExitTx({
        registryMarket: market,
        asset: 'col',
        opId: 21n,
        amount: 100n,
        owner: wave6Owner,
        demoMode: true,
      });
      const step2Result = buildMigrationStep2DepositTx({
        registryMarket: market,
        asset: 'sup',
        opId: 22n,
        amount: 100n,
        owner: wave6Owner,
      });
      const noop = (): void => undefined;
      const render = (step1Sent: boolean, step2Sent: boolean): FakeElementNode =>
        renderMigrationSection({
          registry: DEMO_REGISTRY_UPGRADE,
          registryError: null,
          demoUpgradeSimulated: true,
          demoMode: true,
          markets: [
            { marketId: 0, name: 'TON / USDT', colSymbol: 'TON', loanSymbol: 'USDT' },
          ],
          selectedMarketId: 0,
          migrationMarketId: 0,
          step1Asset: 'col',
          step1Amount: '100',
          step2Asset: 'sup',
          step2Amount: '100',
          step1Result,
          step2Result,
          step1Sent,
          step2Sent,
          tonConnectReady: true,
          error: null,
          nowMs: Date.now(),
          lang: 'en',
          callbacks: {
            onSelectMarket: noop,
            onStep1AssetChange: noop,
            onStep1AmountInput: noop,
            onBuildStep1: noop,
            onStep2AssetChange: noop,
            onStep2AmountInput: noop,
            onBuildStep2: noop,
            onTonConnectSendStep1: noop,
            onTonConnectSendStep2: noop,
          },
        }) as unknown as FakeElementNode;

      const findById = (node: FakeElementNode, id: string): FakeElementNode | null => {
        if (node.id === id) return node;
        for (const child of node.children) {
          if (child instanceof FakeElementNode) {
            const found = findById(child, id);
            if (found) return found;
          }
        }
        return null;
      };
      const collectText = (node: FakeElementNode): string[] => {
        const out: string[] = [];
        if (node.textContent) out.push(node.textContent);
        for (const child of node.children) {
          if (child instanceof FakeElementNode) out.push(...collectText(child));
          else if (child instanceof FakeTextNode) out.push(child.text);
          else out.push(child);
        }
        return out;
      };

      const sent = render(true, true);
      expect(findById(sent, 'btn-migration-step1-send')?.disabled).toBe(true);
      expect(findById(sent, 'btn-migration-step2-send')?.disabled).toBe(true);
      expect(collectText(sent).filter((t) => t === 'Sent — awaiting confirmation')).toHaveLength(
        2
      );

      const unsent = render(false, false);
      expect(findById(unsent, 'btn-migration-step1-send')?.disabled).toBe(false);
      expect(findById(unsent, 'btn-migration-step2-send')?.disabled).toBe(false);
      expect(collectText(unsent)).not.toContain('Sent — awaiting confirmation');
    } finally {
      if (previousDocument === undefined) {
        delete (globalThis as { document?: unknown }).document;
      } else {
        (globalThis as { document?: unknown }).document = previousDocument;
      }
    }
  });
});


describe('Wave 6 #46a frontend regression fixes', () => {
  const realOwnerRaw = `0:${'55'.repeat(32)}`;
  const realPoolRaw = `0:${'61'.repeat(32)}`;
  const realV2PoolRaw = `0:${'62'.repeat(32)}`;
  const realPosRaw = `0:${'63'.repeat(32)}`;

  const makeProof = (overrides: Record<string, unknown> = {}) => {
    const proof: Record<string, unknown> = {
      marketId: 0,
      epochId: '200',
      epochRootHex: 'aa'.repeat(32),
      colFeedId: 0,
      loanFeedId: 1,
      colPriceWad: '5000000000000000000',
      loanPriceWad: '1000000000000000000',
      sampleTs: 1_000,
      dualProofBocBase64: '',
      dualProofCell: null,
      ...overrides,
    };
    if (proof.dualProofCell === null) {
      const makeProofCell = (feedId: number, priceWad: bigint) =>
        beginCell()
          .storeUint(feedId, 16)
          .storeUint(priceWad, 128)
          .storeUint(1_000_000_000_000_000n, 128)
          .storeUint(Number(proof.sampleTs), 32)
          .storeUint(0, 8)
          .endCell();
      proof.dualProofCell = beginCell()
        .storeRef(makeProofCell(Number(proof.colFeedId), BigInt(String(proof.colPriceWad))))
        .storeRef(makeProofCell(Number(proof.loanFeedId), BigInt(String(proof.loanPriceWad))))
        .endCell();
    }
    return proof;
  };

  it('#46a P1-1: oracle proof freshness compares epochId and epochRootHex from health/marketsResp', () => {
    const market = DEMO_MARKETS[0]!;
    const makeCtx = (state: Record<string, unknown>) =>
      ({
        state: { mode: 'testnet', ...state },
        tr: (_ru: string, en: string) => en,
      }) as unknown as TradeViewContext;
    const proofOk = makeProof({ epochRootHex: `0x${'AA'.repeat(32)}` });

    const healthCtx = makeCtx({
      health: { epochId: '200', epochRootHex: 'aa'.repeat(32) },
    });
    expect(
      validateOracleProofFreshness(healthCtx, market, proofOk as any, 'borrow', false, 1_010)
    ).toBeNull();
    expect(
      validateOracleProofFreshness(
        healthCtx,
        market,
        makeProof({ epochId: '201' }) as any,
        'borrow',
        false,
        1_010
      )
    ).toMatch(/epoch|эпох/i);
    expect(
      validateOracleProofFreshness(
        healthCtx,
        market,
        makeProof({ epochRootHex: 'bb'.repeat(32) }) as any,
        'borrow',
        false,
        1_010
      )
    ).toMatch(/root|корень/i);

    const marketsCtx = makeCtx({
      health: null,
      marketsResp: { epochId: '300', epochRootHex: 'cc'.repeat(32) },
    });
    expect(
      validateOracleProofFreshness(
        marketsCtx,
        market,
        makeProof({ epochId: '301', epochRootHex: 'cc'.repeat(32) }) as any,
        'borrow',
        false,
        1_010
      )
    ).toMatch(/epoch|эпох/i);
    expect(
      validateOracleProofFreshness(
        marketsCtx,
        market,
        makeProof({ epochId: '300', epochRootHex: 'dd'.repeat(32) }) as any,
        'borrow',
        false,
        1_010
      )
    ).toMatch(/root|корень/i);
  });

  it('#46a P1-2: non-default signatureHeight is honored by preview buildTransaction and migration Step 1', () => {
    const owner = new Address(0, Buffer.from('55'.repeat(32), 'hex'));
    const userPos = new Address(0, Buffer.from('63'.repeat(32), 'hex'));
    const baseBuild = {
      marketId: 0,
      action: 'withdraw_col' as const,
      opId: 1n,
      amount: 10n,
      shares: 10n,
      owner,
      userPositionAddress: userPos,
      preview: true,
      leafIdx: 5_000,
      signatureHeight: 13,
    };
    const built13 = buildTransaction(baseBuild);
    expect(built13.leafIdx).toBe(5_000);
    expect(built13.requiresPqSignature).toBe(true);
    expect(() => buildTransaction({ ...baseBuild, signatureHeight: 12 })).toThrow(
      /out of range|height/i
    );
    expect(() =>
      buildTransaction({ ...baseBuild, leafIdx: 1_500, signatureHeight: 10 })
    ).toThrow(/out of range|height/i);
    expect(
      buildTransaction({ ...baseBuild, leafIdx: 100, signatureHeight: 10 }).leafIdx
    ).toBe(100);

    const registryMarket = {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: realV2PoolRaw,
      activeCodeHash: '9c'.repeat(32),
      sunsetVersion: 1,
      sunsetPoolAddr: realPoolRaw,
      migrationDeadline: DEMO_MIGRATION_DEADLINE,
    };
    const preview13 = buildMigrationStep1ExitTx({
      registryMarket: registryMarket as any,
      asset: 'col',
      opId: 2n,
      amount: 10n,
      owner,
      liveMode: true,
      v1UserPositionAddress: userPos,
      preview: true,
      leafIdx: 5_000,
      signatureHeight: 13,
    });
    expect(preview13.tx.leafIdx).toBe(5_000);
    expect(() =>
      buildMigrationStep1ExitTx({
        registryMarket: registryMarket as any,
        asset: 'col',
        opId: 2n,
        amount: 10n,
        owner,
        liveMode: true,
        v1UserPositionAddress: userPos,
        preview: true,
        leafIdx: 5_000,
      })
    ).toThrow(/out of range|height/i);
  });

  it('#46a P1-3/P1-4: parses pqInitialized and gates OP_POS_INIT per deployed active position', async () => {
    const rawBase = { ...DEMO_ACCOUNT.positions[0]! };
    expect(parseUserPositionRecord({ ...rawBase, pqInitialized: true }).pqInitialized).toBe(true);
    expect(parseUserPositionRecord({ ...rawBase, pqInitialized: false }).pqInitialized).toBe(false);
    expect(parseUserPositionRecord(rawBase).pqInitialized).toBeUndefined();
    expect(() => parseUserPositionRecord({ ...rawBase, pqInitialized: 'yes' })).toThrow(
      /pqInitialized/
    );

    const position = (overrides: Record<string, unknown> = {}) => ({
      marketId: 0,
      marketName: 'TON / USDT',
      colAmount: '0',
      supAmount: '0',
      debtAmount: '0',
      healthFactor: 1,
      pendingWdCol: '0',
      pendingWdSup: '0',
      positionAddress: realPosRaw,
      poolAddress: realPoolRaw,
      isSunset: false,
      ...overrides,
    });
    const initializedAccount = {
      address: realOwnerRaw,
      xmssHeight: 12,
      xmssRootHex: 'ab'.repeat(32),
      positions: [],
    };
    const makeCtx = (opts: {
      positions?: any[];
      account?: any;
      wallet?: string;
      selectedPool?: string | null;
      action?: string;
      sendFn?: jest.Mock;
      keystore?: any;
      market?: any;
    } = {}) => {
      const positions = opts.positions ?? [];
      const account =
        opts.account === undefined
          ? { ...initializedAccount, positions }
          : opts.account === null
            ? null
            : opts.account;
      const state: any = {
        mode: 'testnet',
        action: opts.action ?? 'borrow',
        userPositionAddressInput: '',
        walletMode: 'tonconnect',
        busy: null,
        signError: null,
        buildError: null,
        inlinePqPrompt: false,
        unlockedKeystore: opts.keystore ?? null,
        account,
        selectedMarketId: 0,
        sessionFlowsUsd: {},
        sessionTxHistory: [],
      };
      const ctx: any = {
        state,
        tr: (_ru: string, en: string) => en,
        t: (key: string) => key,
        walletAddressRaw: () => opts.wallet ?? realOwnerRaw,
        resolveSelectedPoolAddress: () =>
          opts.selectedPool === undefined ? realPoolRaw : opts.selectedPool,
        resolveActivePositionRecord: (marketId: number) =>
          (state.account?.positions ?? []).find((p: any) => p.marketId === marketId) ?? null,
        keystoreVault: null,
        currentNetworkId: () => -3,
        walletMode: 'tonconnect',
        walletSendTransaction: opts.sendFn ?? jest.fn(),
        walletConnectedChain: () => '-3',
        showToast: () => undefined,
        rerender: () => undefined,
        onOpenSettings: () => undefined,
        nextOpId: () => 1n,
      };
      return ctx as TradeViewContext;
    };
    const market = DEMO_MARKETS[0]!;

    const noPositionCtx = makeCtx({ positions: [] });
    const noPositionGate = evaluatePosInitRequirement(noPositionCtx, market);
    expect(noPositionGate.required).toBe(true);
    expect(noPositionGate.needsDepositFirst).toBe(true);

    const placeholderPosCtx = makeCtx({
      positions: [position({ positionAddress: `0:${'b0'.repeat(32)}` })],
    });
    expect(evaluatePosInitRequirement(placeholderPosCtx, market).needsDepositFirst).toBe(true);

    const wrongPoolCtx = makeCtx({
      positions: [position({ poolAddress: `0:${'62'.repeat(32)}` })],
      selectedPool: realPoolRaw,
    });
    expect(evaluatePosInitRequirement(wrongPoolCtx, market).needsDepositFirst).toBe(true);

    const falseCtx = makeCtx({
      positions: [
        position({ marketId: 0, pqInitialized: false }),
        position({ marketId: 1, poolAddress: realV2PoolRaw, positionAddress: `0:${'64'.repeat(32)}`, pqInitialized: true }),
      ],
    });
    const falseGate = evaluatePosInitRequirement(falseCtx, market);
    expect(falseGate.required).toBe(true);
    expect(falseGate.needsDepositFirst).toBe(false);

    const trueCtx = makeCtx({
      positions: [position({ pqInitialized: true })],
      account: { address: realOwnerRaw, xmssHeight: 0, xmssRootHex: '', positions: [position({ pqInitialized: true })] },
    });
    expect(evaluatePosInitRequirement(trueCtx, market).required).toBe(false);

    const legacySingleCtx = makeCtx({
      positions: [position()],
    });
    expect(evaluatePosInitRequirement(legacySingleCtx, market).required).toBe(false);

    const legacyMultiCtx = makeCtx({
      positions: [
        position({ marketId: 0 }),
        position({
          marketId: 1,
          poolAddress: realV2PoolRaw,
          positionAddress: `0:${'64'.repeat(32)}`,
        }),
      ],
    });
    const legacyMultiGate = evaluatePosInitRequirement(legacyMultiCtx, market);
    expect(legacyMultiGate.required).toBe(true);
    expect(legacyMultiGate.needsDepositFirst).toBe(false);

    const keystore = {
      public: {
        root_hex: 'ab'.repeat(32),
        pk_seed_hex: 'cd'.repeat(32),
        height: 12,
      },
    };
    const sendFn = jest.fn().mockResolvedValue(undefined);
    const activateNoPosCtx = makeCtx({ positions: [], sendFn, keystore });
    await activatePqKeyOnChain(activateNoPosCtx, market);
    expect(sendFn).not.toHaveBeenCalled();
    expect(activateNoPosCtx.state.signError).toContain(
      'Deposit supply or collateral on this market first to deploy your position contract'
    );

    const sendMismatch = jest.fn().mockResolvedValue(undefined);
    const activateOwnerMismatchCtx = makeCtx({
      positions: [position({ pqInitialized: false })],
      wallet: `0:${'66'.repeat(32)}`,
      sendFn: sendMismatch,
      keystore,
    });
    await activatePqKeyOnChain(activateOwnerMismatchCtx, market);
    expect(sendMismatch).not.toHaveBeenCalled();
    expect(activateOwnerMismatchCtx.state.signError).toMatch(/owner|владел/i);
  });

  it('#46a P1-5: live migration rejects placeholder/repeated-byte v1/v2 pools and v1 UserPosition', () => {
    const makeMarket = (overrides: Record<string, unknown> = {}) => ({
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: realV2PoolRaw,
      activeCodeHash: '9c'.repeat(32),
      sunsetVersion: 1,
      sunsetPoolAddr: realPoolRaw,
      migrationDeadline: DEMO_MIGRATION_DEADLINE,
      ...overrides,
    });
    const placeholders = [
      `0:${'b0'.repeat(32)}`,
      `0:${'c1'.repeat(32)}`,
      `0:${'00'.repeat(32)}`,
      `0:${'aa'.repeat(32)}`,
    ];
    for (const field of ['sunsetPoolAddr', 'activePoolAddr'] as const) {
      for (const bad of placeholders) {
        expect(() =>
          verifyRegistryMarket(makeMarket({ [field]: bad }) as any, { liveMode: true })
        ).toThrow(/placeholder|Live Mode/i);
        expect(() =>
          verifyRegistryMarket(makeMarket({ [field]: bad }) as any, { demoMode: false })
        ).toThrow(/placeholder/i);
        expect(() =>
          verifyRegistryMarket(makeMarket({ [field]: bad }) as any, { liveMode: false })
        ).not.toThrow();
      }
    }
    const owner = new Address(0, Buffer.from('55'.repeat(32), 'hex'));
    for (const bad of placeholders) {
      expect(() =>
        buildMigrationStep1ExitTx({
          registryMarket: makeMarket() as any,
          asset: 'col',
          opId: 1n,
          amount: 10n,
          owner,
          liveMode: true,
          v1UserPositionAddress: bad,
        })
      ).toThrow(/placeholder|Live Mode/i);
      expect(() =>
        buildMigrationStep2DepositTx({
          registryMarket: makeMarket({ activePoolAddr: bad }) as any,
          asset: 'sup',
          opId: 1n,
          amount: 10n,
          owner,
          liveMode: true,
        })
      ).toThrow(/placeholder|Live Mode/i);
    }
    expect(() =>
      buildMigrationStep1ExitTx({
        registryMarket: makeMarket({ sunsetPoolAddr: `0:${'b0'.repeat(32)}` }) as any,
        asset: 'col',
        opId: 1n,
        amount: 10n,
        owner,
        liveMode: true,
        v1UserPositionAddress: realPosRaw,
      })
    ).toThrow(/placeholder|Live Mode/i);
    expect(() =>
      buildMigrationStep2DepositTx({
        registryMarket: makeMarket({ activePoolAddr: `0:${'b0'.repeat(32)}` }) as any,
        asset: 'sup',
        opId: 1n,
        amount: 10n,
        owner,
        demoMode: true,
      })
    ).not.toThrow();
  });

  it('#46a P1-6: validateActionPreSign blocks supply emergency_exit while halted insolvent', () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const base = {
      marketId: 0,
      action: 'emergency_exit' as const,
      amount: 10n,
      owner: realOwnerRaw,
      userPositionAddress: realPosRaw,
      hasDebt: false,
      validUntil: nowSec + 600,
      leafIdx: 2,
      nowSec,
      liveMode: true,
      market: {
        paused: false,
        haltedInsolvent: true,
        sunsetMode: false,
        securityGuards: null,
      },
    };
    expect(validateActionPreSign({ ...base, exitIsCol: false })).toMatch(
      /halted|insolvent|emergency_exit/i
    );
    expect(validateActionPreSign({ ...base, exitIsCol: true })).toBeNull();
  });

  it('#46a P2-7: actionRefreshLivePrices discards stale result after mode/demo switch', async () => {
    const livePricesModule = require('../src/tma/src/livePrices');
    const makeCtx = (mode: 'mainnet' | 'testnet' | 'demo') =>
      ({
        state: {
          mode,
          client: {},
          busy: null,
          livePrices: null,
        },
        rerender: jest.fn(),
      }) as unknown as Parameters<typeof actionRefreshLivePrices>[0];
    for (const nextMode of ['demo', 'mainnet'] as const) {
      let resolveFetch!: (value: any) => void;
      const pending = new Promise((resolve) => {
        resolveFetch = resolve;
      });
      const spy = jest
        .spyOn(livePricesModule, 'fetchLiveMarketPrices')
        .mockReturnValue(pending as any);
      try {
        const ctx = makeCtx('testnet');
        const task = actionRefreshLivePrices(ctx);
        ctx.state.mode = nextMode;
        resolveFetch({
          TON: { priceUsd: 5 },
          tsTON: { priceUsd: 5 },
          USDT: { priceUsd: 1 },
          tstonPerTon: 1,
          sourcesUsed: ['test'],
          fetchedAtSec: 123,
        });
        await task;
        expect(ctx.state.livePrices).toBeNull();
        expect(ctx.rerender).not.toHaveBeenCalled();
      } finally {
        spy.mockRestore();
      }
    }
  });

  it('#46a P2-8: actionApplyCustomUrl resets swap simulation/receipt/quote generation', () => {
    const swap = {
      offerToken: 'GRAM',
      askToken: 'USDT',
      offerInput: '1',
      slippagePct: 1,
      simulation: { ok: true } as any,
      simulationError: 'old error',
      simulationLoading: true,
      quoteStatusNotice: 'old notice',
      quoteRefreshPending: true,
      quoteGeneration: 4,
      chartTimeframe: '7d',
      receipt: { tx: true } as any,
      busy: true,
    };
    const state: any = {
      mode: 'demo',
      devModeUnlocked: true,
      built: { old: true },
      buildError: 'err',
      signError: 'err',
      lastTxSent: true,
      localTestApplied: true,
      swap,
      customUrl: '',
      livePrices: { stale: true },
      walletBalances: { stale: true },
    };
    const ctx = {
      state,
      tr: (_ru: string, en: string) => en,
      rerender: () => undefined,
      devModeAvailable: () => true,
      disconnectDemoWallet: jest.fn(),
    } as unknown as Parameters<typeof actionApplyCustomUrl>[0];
    actionApplyCustomUrl(ctx);
    expect(state.mode).not.toBe('demo');
    expect(swap.quoteGeneration).toBe(5);
    expect(swap.simulation).toBeNull();
    expect(swap.simulationError).toBeNull();
    expect(swap.simulationLoading).toBe(false);
    expect(swap.receipt).toBeNull();
    expect(swap.busy).toBe(false);
    expect(swap.quoteStatusNotice).toBeNull();
    expect(swap.quoteRefreshPending).toBe(false);
    expect(state.livePrices).toBeNull();
  });

  it('#46a P2-9: one-click wton_wrap session tracking uses real sub-op labels and flows', async () => {
    const market = DEMO_MARKETS[0]!;
    const state: any = {
      lang: 'en',
      mode: 'demo',
      route: 'trade',
      selectedMarketId: market.marketId,
      selectedSlot: 0,
      account: null,
      action: 'deposit_col',
      amountInput: '2',
      guardInput: '',
      exitIsCol: true,
      claimIsCol: false,
      recipientInput: '',
      poolAddressInput: '',
      userPositionAddressInput: '',
      userJettonWalletAddressInput: '',
      wtonMasterInput: `0:${'a2'.repeat(32)}`,
      oneClickDepositCol: false,
      priceDropPct: 0,
      built: null,
      buildError: null,
      signError: null,
      busy: null,
      inlinePqPrompt: false,
      walletNotice: null,
      localTestApplied: false,
      lastTxSent: false,
      registry: null,
      livePrices: null,
      sessionFlowsUsd: {},
      sessionTxHistory: [],
    };
    const ctx = {
      state,
      t: (key: string) => key,
      tr: (_ru: string, en: string) => en,
      currentMarket: () => market,
      currentMetrics: (m: any) => computeMarketMetrics(m),
      sortedMarkets: () => [market],
      resolveActivePositionRecord: () => null,
      resolveSelectedPoolAddress: () => realPoolRaw,
      ownerRaw: () => realOwnerRaw,
      walletAddressRaw: () => realOwnerRaw,
      walletMode: 'watch',
      walletSendTransaction: null,
      currentNetworkId: () => -239,
      actionDisplayLabel: (action: string) => localizeActionLabel('en', action),
      showToast: () => undefined,
      rerender: () => undefined,
      nextOpId: () => 9_876_543n,
      runKytScreenedAction: async (_actors: any, _label: any, action: any) => ({
        allowed: true,
        result: await action(),
      }),
      isLocalTestMode: () => false,
      keystoreVault: null,
      fetchAccount: async () => undefined,
      syncLeafTrackerFromKeystore: () => undefined,
      reconcileKeystoreFromVault: () => null,
      hasLiveStoredKeystore: () => false,
      setPendingFocus: () => undefined,
      openWalletModal: () => undefined,
      unlockKeystore: async () => undefined,
      createEncryptedKeystore: async () => undefined,
      invalidateDraft: () => undefined,
    } as unknown as TradeViewContext;

    const actions = createTradeActions(ctx);
    await actions.handleBuild(true);
    expect(state.built?.action).toBe('wton_wrap');
    expect(state.built?.oneClickWtonSubOp).toBe('deposit_col');
    const details = sessionBuiltAmountDetails(state.built!, market, true);
    expect(details.isColToken).toBe(true);
    expect(state.sessionTxHistory).toHaveLength(1);
    expect(state.sessionTxHistory[0].actionLabel).toBe(localizeActionLabel('en', 'deposit_col'));
    expect(state.sessionTxHistory[0].actionLabel).not.toBe(localizeActionLabel('en', 'wton_wrap'));
    expect(state.sessionFlowsUsd[0]).toBeGreaterThan(0);
  });
});

describe('Official TON Connect UI transaction confirmation modals', () => {
  const callPrivate = <T>(target: unknown, method: string, ...args: unknown[]): T =>
    (target as unknown as Record<string, (...a: unknown[]) => T>)[method]!(...args);

  afterEach(() => {
    mockTonConnectUiConstructorOptions.length = 0;
  });

  it('sendTransaction forwards { modals: all, notifications: all } to tonConnectUi.sendTransaction', async () => {
    const tx = {
      validUntil: Math.floor(Date.now() / 1000) + 300,
      messages: [
        {
          address: DEFAULT_TEST_WALLET_ADDRESS,
          amount: '100000000',
          payload: 'te6cc',
        },
      ],
    };
    const sendTransaction = jest.fn(async () => ({ boc: 'te6cc' }));
    const adapter = createWalletAdapter({ win: {} });
    (adapter as unknown as Record<string, unknown>).tonConnectUi = {
      connected: true,
      account: { address: DEFAULT_TEST_WALLET_ADDRESS, chain: '-239' },
      sendTransaction,
    };

    await expect(adapter.sendTransaction(tx)).resolves.toEqual({ boc: 'te6cc' });
    expect(sendTransaction).toHaveBeenCalledWith(
      tx,
      expect.objectContaining({
        modals: 'all',
        notifications: 'all',
        signal: expect.any(AbortSignal),
      })
    );
  });

  it('cancelPendingTransaction aborts an in-flight sendTransaction and clears pendingTxAbort', async () => {
    const tx = {
      validUntil: Math.floor(Date.now() / 1000) + 300,
      messages: [
        {
          address: DEFAULT_TEST_WALLET_ADDRESS,
          amount: '100000000',
          payload: 'te6cc',
        },
      ],
    };
    const sendTransaction = jest.fn(() => new Promise(() => undefined));
    const closeModal = jest.fn();
    const adapter = createWalletAdapter({ win: {} });
    (adapter as unknown as Record<string, unknown>).tonConnectUi = {
      connected: true,
      account: { address: DEFAULT_TEST_WALLET_ADDRESS, chain: '-239' },
      sendTransaction,
      closeModal,
    };

    const pending = adapter.sendTransaction(tx);
    await Promise.resolve();
    expect(sendTransaction).toHaveBeenCalledTimes(1);
    expect((adapter as unknown as Record<string, unknown>).pendingTxAbort).toBeTruthy();

    const expectation = expect(pending).rejects.toThrow('Transaction request cancelled');
    adapter.cancelPendingTransaction?.();
    await expectation;

    const sendOptions = (sendTransaction.mock.calls[0] as unknown[] | undefined)?.[1] as
      | { signal?: AbortSignal }
      | undefined;
    expect(sendOptions?.signal?.aborted).toBe(true);
    expect(closeModal).toHaveBeenCalledTimes(1);
    expect((adapter as unknown as Record<string, unknown>).pendingTxAbort).toBeNull();
  });

  it('createTonConnectUi configures actionsConfiguration and wraps an existing sdk via connector', async () => {
    const previousWindow = (globalThis as { window?: unknown }).window;
    const previousDocument = (globalThis as { document?: unknown }).document;
    (globalThis as { window?: unknown }).window = {
      location: { href: 'https://app-tinta.inf-dev.org/app.html' },
    };
    (globalThis as { document?: unknown }).document = {};
    try {
      const adapter = createWalletAdapter({ win: {} });
      const fakeSdk = { connected: true };
      (adapter as unknown as Record<string, unknown>).sdk = fakeSdk;

      const ui = await callPrivate<unknown>(adapter, 'createTonConnectUi', 'en');
      expect(ui).toBeTruthy();
      expect(mockTonConnectUiConstructorOptions).toHaveLength(1);
      expect(mockTonConnectUiConstructorOptions[0]).toEqual(
        expect.objectContaining({
          connector: fakeSdk,
          language: 'en',
          restoreConnection: false,
          actionsConfiguration: { modals: 'all', notifications: 'all' },
        })
      );
      expect(mockTonConnectUiConstructorOptions[0]).not.toHaveProperty('manifestUrl');

      const freshAdapter = createWalletAdapter({ win: {} });
      await callPrivate<unknown>(freshAdapter, 'createTonConnectUi', 'en');
      expect(mockTonConnectUiConstructorOptions[1]).toEqual(
        expect.objectContaining({
          manifestUrl: 'https://app-tinta.inf-dev.org/tonconnect-manifest.json',
          language: 'en',
          restoreConnection: true,
          actionsConfiguration: { modals: 'all', notifications: 'all' },
        })
      );
    } finally {
      if (previousWindow === undefined) {
        delete (globalThis as { window?: unknown }).window;
      } else {
        (globalThis as { window?: unknown }).window = previousWindow;
      }
      if (previousDocument === undefined) {
        delete (globalThis as { document?: unknown }).document;
      } else {
        (globalThis as { document?: unknown }).document = previousDocument;
      }
    }
  });

  it('applyTonConnectUiOptions applies actionsConfiguration with all modals and notifications', () => {
    const adapter = createWalletAdapter({ win: {} });
    const fakeUi = { uiOptions: null as unknown };

    callPrivate<void>(adapter, 'applyTonConnectUiOptions', fakeUi, 'en');
    expect(fakeUi.uiOptions).toEqual({
      language: 'en',
      actionsConfiguration: { modals: 'all', notifications: 'all' },
    });
  });
});

describe('Wave 7 Quantum Key UI & cancelable wallet tx', () => {
  class FakeTextNode {
    constructor(readonly text: string) {}
  }
  class FakeElement {
    id = '';
    className = '';
    textContent = '';
    disabled = false;
    type = '';
    placeholder = '';
    value = '';
    checked = false;
    title = '';
    tabIndex = 0;
    hidden = false;
    htmlFor = '';
    autocomplete = '';
    inputMode = '';
    spellcheck = true;
    rows = 0;
    accept = '';
    files: unknown = null;
    dataset: Record<string, string> = {};
    children: Array<FakeElement | FakeTextNode | string> = [];
    private attributes = new Map<string, string>();
    private listeners = new Map<string, Array<(event: unknown) => void>>();
    classList = {
      add: (...classes: string[]): void => {
        const current = new Set(this.className.split(/\s+/).filter(Boolean));
        for (const cls of classes) current.add(cls);
        this.className = [...current].join(' ');
      },
      remove: (...classes: string[]): void => {
        const remove = new Set(classes);
        this.className = this.className
          .split(/\s+/)
          .filter((cls) => cls && !remove.has(cls))
          .join(' ');
      },
      toggle: (cls: string): void => {
        if (this.classList.contains(cls)) this.classList.remove(cls);
        else this.classList.add(cls);
      },
      contains: (cls: string): boolean => this.className.split(/\s+/).includes(cls),
    };
    constructor(readonly tagName: string) {}
    get childElementCount(): number {
      return this.children.filter((child) => child instanceof FakeElement).length;
    }
    append(...nodes: Array<FakeElement | FakeTextNode | string | null | undefined | false>): void {
      for (const node of nodes) {
        if (node === null || node === undefined || node === false) continue;
        this.children.push(node);
      }
    }
    appendChild(node: FakeElement | FakeTextNode | string): unknown {
      this.children.push(node);
      return node;
    }
    replaceChildren(...nodes: Array<FakeElement | FakeTextNode | string | null | undefined | false>): void {
      this.children = [];
      this.append(...nodes);
    }
    setAttribute(name: string, value: string): void {
      this.attributes.set(name, String(value));
    }
    getAttribute(name: string): string | null {
      return this.attributes.get(name) ?? null;
    }
    hasAttribute(name: string): boolean {
      return this.attributes.has(name);
    }
    remove(): void {}
    addEventListener(type: string, fn: (event: unknown) => void): void {
      const current = this.listeners.get(type) ?? [];
      current.push(fn);
      this.listeners.set(type, current);
    }
    removeEventListener(type: string, fn: (event: unknown) => void): void {
      const current = this.listeners.get(type) ?? [];
      this.listeners.set(
        type,
        current.filter((item) => item !== fn)
      );
    }
    click(): void {
      if (this.disabled) return;
      const event = {
        type: 'click',
        key: '',
        target: this,
        currentTarget: this,
        preventDefault(): void {},
        stopPropagation(): void {},
      };
      for (const fn of [...(this.listeners.get('click') ?? [])]) fn(event);
    }
    pressKey(key: string): void {
      const event = {
        type: 'keydown',
        key,
        target: this,
        currentTarget: this,
        preventDefault(): void {},
        stopPropagation(): void {},
      };
      for (const fn of [...(this.listeners.get('keydown') ?? [])]) fn(event);
    }
  }

  const withFakeDom = <T>(fn: () => T): T => {
    const previousDocument = (globalThis as { document?: unknown }).document;
    const body = new FakeElement('body');
    (globalThis as { document?: unknown }).document = {
      body,
      createElement: (tag: string) => new FakeElement(tag),
      createElementNS: (_ns: string, tag: string) => new FakeElement(tag),
      createTextNode: (text: string) => new FakeTextNode(text),
      getElementById: () => null,
      querySelector: () => null,
      querySelectorAll: () => [],
    };
    try {
      return fn();
    } finally {
      if (previousDocument === undefined) {
        delete (globalThis as { document?: unknown }).document;
      } else {
        (globalThis as { document?: unknown }).document = previousDocument;
      }
    }
  };

  const walkFake = (node: unknown, out: unknown[] = []): unknown[] => {
    out.push(node);
    if (node instanceof FakeElement) {
      for (const child of node.children) walkFake(child, out);
    }
    return out;
  };
  const collectText = (node: unknown): string => {
    if (node instanceof FakeTextNode) return node.text;
    if (typeof node === 'string') return node;
    if (node instanceof FakeElement) {
      let out = node.textContent ?? '';
      for (const child of node.children) out += collectText(child);
      return out;
    }
    return '';
  };
  const byId = (root: unknown, id: string): FakeElement | null => {
    for (const node of walkFake(root)) {
      if (node instanceof FakeElement && node.id === id) return node;
    }
    return null;
  };
  const byClass = (root: unknown, className: string): FakeElement[] =>
    walkFake(root).filter(
      (node): node is FakeElement =>
        node instanceof FakeElement && node.className.split(/\s+/).includes(className)
    );

  const keystoreFixture = {
    public: {
      root_hex: 'ab'.repeat(32),
      fingerprint_sha256: 'cd'.repeat(32),
      height: 12,
      leaf_count: 4096,
      slot_capacity: 4096,
      slots: [{ capacity: 4096, next_leaf: 12 }],
    },
  };

  it('buildPqKeyModal renders setup, locked and active states cleanly with inline replace confirm', () => {
    withFakeDom(() => {
      const previousWindow = (globalThis as { window?: unknown }).window;
      const confirmSpy = jest.fn(() => true);
      (globalThis as { window?: unknown }).window = { confirm: confirmSpy };
      try {
        const base = {
          lang: 'en' as const,
          keystore: null,
          unlockedKeystore: null,
          hasStoredKeystore: false,
          markets: [],
          busy: false,
          onClose: jest.fn(),
          onCreate: jest.fn(),
          onUnlock: jest.fn(),
          onLock: jest.fn(),
          onSaveBackup: jest.fn(),
          onRestore: jest.fn(),
          onReplace: jest.fn(),
          onActivateMarket: jest.fn(),
        };

        // setup
        const setup = buildPqKeyModal(base);
        expect(setup.className).toContain('pq-modal-backdrop');
        expect(collectText(setup)).toContain('Quantum Key');
        expect(collectText(setup)).toContain('Create key');
        expect(collectText(setup)).toContain('Restore from backup');
        expect(byClass(setup, 'pq-modal-icon')).toHaveLength(0);
        expect(byClass(setup, 'pq-status-tag')).toHaveLength(1);
        const setupInput = byId(setup, 'pqKeyCreatePassword')!;
        const setupConfirm = byId(setup, 'pqKeyCreatePasswordConfirm')!;
        expect(setupInput.type).toBe('password');
        expect(setupConfirm.type).toBe('password');
        setupInput.value = 'password123';
        setupConfirm.value = 'different';
        byId(setup, 'pqKeyCreateBtn')!.click();
        expect(base.onCreate).not.toHaveBeenCalled();
        expect(byId(setup, 'pqKeyCreatePasswordMismatch')!.hidden).toBe(false);
        setupConfirm.value = 'password123';
        byId(setup, 'pqKeyCreateBtn')!.click();
        expect(base.onCreate).toHaveBeenCalledWith('password123');
        byId(setup, 'pqKeyRestoreFromSetupBtn')!.click();
        expect(base.onRestore).toHaveBeenCalledTimes(1);
        expect(byId(setup, 'pqKeyUnlockPassword')).toBeNull();

        // locked + inline replace confirm (never window.confirm)
        const locked = buildPqKeyModal({
          ...base,
          keystore: keystoreFixture as any,
          hasStoredKeystore: true,
        });
        expect(collectText(locked)).toContain('Locked');
        expect(byClass(locked, 'pq-status-pill')).toHaveLength(0);
        const unlockInput = byId(locked, 'pqKeyUnlockPassword')!;
        expect(unlockInput.type).toBe('password');
        unlockInput.value = 'secret-pass';
        byId(locked, 'pqKeyUnlockBtn')!.click();
        expect(base.onUnlock).toHaveBeenCalledWith('secret-pass');
        expect(byClass(locked, 'pq-confirm-bar')).toHaveLength(0);
        byId(locked, 'pqKeyReplaceBtn')!.click();
        expect(confirmSpy).not.toHaveBeenCalled();
        const confirmBar = byClass(locked, 'pq-confirm-bar')[0];
        expect(confirmBar).toBeTruthy();
        expect(collectText(confirmBar)).toContain('Replace key?');
        byId(locked, 'pqKeyReplaceConfirmBtn')!.click();
        expect(base.onReplace).toHaveBeenCalledTimes(1);

        // active + single solid summary card with inline market activation
        const active = buildPqKeyModal({
          ...base,
          keystore: keystoreFixture as any,
          unlockedKeystore: keystoreFixture as any,
          hasStoredKeystore: true,
          markets: [
            { marketId: 0, label: 'TON / USDT', activated: true },
            { marketId: 1, label: 'wstTON / USDT', activated: false },
          ],
        });
        expect(collectText(active)).toContain('Active');
        expect(byClass(active, 'pq-modal-icon')).toHaveLength(0);
        expect(byClass(active, 'pq-summary-card')).toHaveLength(1);
        const summaryText = collectText(byClass(active, 'pq-summary-card')[0]!);
        expect(summaryText).toContain('Signatures');
        expect(summaryText).toContain('4,084 left');
        expect(summaryText).toContain('Key ID');
        expect(summaryText).toContain('ababab…ababab');
        const rows = byClass(active, 'pq-market-row');
        expect(rows).toHaveLength(2);
        expect(collectText(rows[0]!)).toContain('Active');
        expect(byClass(rows[0]!, 'pq-market-state').length).toBe(1);
        expect(byClass(active, 'pq-market-badge')).toHaveLength(0);
        const activateBtn = byId(active, 'pqActivateMarketBtn-1')!;
        expect(activateBtn.textContent).toBe('Activate');
        activateBtn.click();
        expect(base.onActivateMarket).toHaveBeenCalledWith(1);
        expect(byId(active, 'pqKeyLockBtn')).toBeTruthy();
        expect(byId(active, 'pqKeySaveBackupBtn')).toBeTruthy();
        expect(byId(active, 'pqKeyRestoreBtn')).toBeTruthy();
        expect(byId(active, 'pqKeyAdvancedToggle')).toBeNull();
        expect(byId(active, 'pqKeyReplaceConfirmBar')).toBeNull();
        byId(active, 'pqKeyReplaceBtn')!.click();
        expect(byId(active, 'pqKeyReplaceConfirmBar')).toBeTruthy();
        byId(active, 'pqKeyReplaceCancelBtn')!.click();
        expect(byId(active, 'pqKeyReplaceConfirmBar')).toBeNull();

        // confirming market shows muted Confirming… and no duplicate Activate button
        const confirming = buildPqKeyModal({
          ...base,
          keystore: keystoreFixture as any,
          unlockedKeystore: keystoreFixture as any,
          hasStoredKeystore: true,
          markets: [
            { marketId: 2, label: 'tsTON / USDT', activated: false, confirming: true },
          ],
        });
        const confirmingRow = byId(confirming, 'pqActivateMarketBtn-2');
        expect(confirmingRow).toBeNull();
        expect(collectText(confirming)).toContain('Confirming…');
        const confirmingState = byClass(confirming, 'pq-market-state');
        expect(confirmingState).toHaveLength(1);
        expect(confirmingState[0]!.className).toContain('confirming');

        // busy activation shows Cancel and disables activation controls
        const cancelSpy = jest.fn();
        const busy = buildPqKeyModal({
          ...base,
          keystore: keystoreFixture as any,
          unlockedKeystore: keystoreFixture as any,
          hasStoredKeystore: true,
          markets: [{ marketId: 1, label: 'wstTON / USDT', activated: false }],
          busy: true,
          busyLabel: 'Waiting for wallet approval…',
          onCancelPendingTx: cancelSpy,
        });
        expect(collectText(busy)).toContain('Waiting for wallet approval…');
        expect(byId(busy, 'pqActivateMarketBtn-1')!.disabled).toBe(true);
        const cancelBtn = byId(busy, 'pqKeyCancelTxBtn')!;
        expect(cancelBtn.textContent).toBe('Cancel');
        cancelBtn.click();
        expect(cancelSpy).toHaveBeenCalledTimes(1);
      } finally {
        if (previousWindow === undefined) {
          delete (globalThis as { window?: unknown }).window;
        } else {
          (globalThis as { window?: unknown }).window = previousWindow;
        }
      }
    });
  });

  it('tradeView buildPosInitPrompt uses clean consumer copy with no raw opcode jargon', () => {
    const realOwnerRaw = `0:${'55'.repeat(32)}`;
    const realPoolRaw = `0:${'61'.repeat(32)}`;
    const realPosRaw = `0:${'63'.repeat(32)}`;
    const market = DEMO_MARKETS[0]!;
    const basePosition = {
      marketId: 0,
      marketName: 'TON / USDT',
      colAmount: '1000000000',
      supAmount: '0',
      debtAmount: '0',
      healthFactor: 2,
      pendingWdCol: '0',
      pendingWdSup: '0',
      positionAddress: realPosRaw,
      poolAddress: realPoolRaw,
      isSunset: false,
    };
    const makeCtx = (opts: {
      positions?: any[];
      keystore?: any;
      busy?: string | null;
      onOpenSettings?: jest.Mock;
      cancelPendingWalletTx?: jest.Mock;
      confirming?: boolean;
      verifyPosInitOnChain?: (address: string) => Promise<boolean>;
      onPosInitSubmitted?: (address: string) => void;
    } = {}) => {
      const positions = opts.positions ?? [];
      const state: any = {
        mode: 'testnet',
        action: 'borrow',
        lang: 'en',
        userPositionAddressInput: '',
        walletMode: 'tonconnect',
        busy: opts.busy ?? null,
        signError: null,
        buildError: null,
        inlinePqPrompt: false,
        unlockedKeystore: opts.keystore ?? null,
        account: { address: realOwnerRaw, positions },
        exitIsCol: true,
        claimIsCol: true,
        oneClickDepositCol: false,
        openPanels: new Set<string>(),
        terminalMoreOpen: false,
        kytScreening: null,
        livePrices: null,
        walletBalances: null,
        guardInput: '',
        recipientInput: '',
        poolAddressInput: '',
        userJettonWalletAddressInput: '',
        priceDropPct: 0,
        wasmStatus: 'WASM ready (real aegis_pq_wasm.wasm)',
        localTestApplied: false,
        lastTxSent: false,
        built: null,
      };
      const ctx: any = {
        state,
        t: (key: string) => key,
        tr: (_ru: string, en: string) => en,
        currentMarket: () => market,
        currentMetrics: (m: any) => computeMarketMetrics(m),
        sortedMarkets: () => [market],
        resolveActivePositionRecord: (marketId: number) =>
          positions.find((pos) => pos.marketId === marketId) ?? null,
        resolveSelectedPoolAddress: () => realPoolRaw,
        walletAddressRaw: () => realOwnerRaw,
        walletMode: 'tonconnect',
        walletSendTransaction: jest.fn().mockResolvedValue(undefined),
        walletConnectedChain: () => '-3',
        currentNetworkId: () => -3,
        showToast: () => undefined,
        rerender: () => undefined,
        onOpenSettings: opts.onOpenSettings ?? jest.fn(),
        cancelPendingWalletTx: opts.cancelPendingWalletTx,
        isPosInitConfirming: () => opts.confirming === true,
        onPosInitSubmitted: opts.onPosInitSubmitted,
        verifyPosInitOnChain: opts.verifyPosInitOnChain,
        nextOpId: () => 1n,
        keystoreVault: null,
        actionDisplayLabel: (action: string) => localizeActionLabel('en', action),
        invalidateDraft: () => undefined,
        presetAmountFor: () => '',
        modalMaxAmount: () => '',
        primaryActionLabel: () => 'Supply',
        onPrimaryAction: () => undefined,
        onTxHistoryLink: () => undefined,
        onResetDraft: () => undefined,
        onPanelToggle: () => undefined,
        onMoreToggle: () => undefined,
        onActionSelect: () => undefined,
      };
      return ctx as TradeViewContext;
    };

    withFakeDom(() => {
      // Deposit-first gate: clean copy, no opcode/user-position jargon.
      const depositCtx = makeCtx();
      const depositPrompt = buildPosInitPrompt(depositCtx, market)!;
      expect(depositPrompt).toBeTruthy();
      const depositText = collectText(depositPrompt);
      expect(depositText).toContain('Deposit required first');
      expect(depositText).not.toMatch(/OP_POS_INIT|0xae100001|UserPosition/i);
      expect(byClass(depositPrompt, 'pos-init-pill')).toHaveLength(0);

      // Activation gate with keystore: consumer copy, activate/cancel states.
      const position = { ...basePosition, pqInitialized: false };
      const activateCtx = makeCtx({ positions: [position], keystore: keystoreFixture });
      const activatePrompt = buildPosInitPrompt(activateCtx, market)!;
      const activateText = collectText(activatePrompt);
      expect(activateText).toContain('Activate Quantum Key');
      expect(activateText).toContain('Activate in Wallet');
      expect(activateText).not.toMatch(/OP_POS_INIT|0xae100001|UserPosition/i);
      expect(byClass(activatePrompt, 'pos-init-pill')).toHaveLength(0);
      expect(byId(activatePrompt, 'btn-pos-init-cancel')).toBeNull();

      // Instant on-chain confirmation state: calm title, single hint, disabled CTA.
      const confirmingCtx = makeCtx({
        positions: [position],
        keystore: keystoreFixture,
        confirming: true,
      });
      const confirmingPrompt = buildPosInitPrompt(confirmingCtx, market)!;
      const confirmingText = collectText(confirmingPrompt);
      expect(confirmingText).toContain('Activating Quantum Key');
      expect(confirmingText).toContain(
        'Confirming on TON — updates automatically in a few seconds.'
      );
      expect(confirmingText).toContain('Confirming on-chain…');
      expect(confirmingText).not.toMatch(/One-time|ONE-TIME|Step 1|ONE-TIME/i);
      expect(byClass(confirmingPrompt, 'pos-init-pill')).toHaveLength(0);
      const confirmBtn = byId(confirmingPrompt, 'btn-pos-init-activate')!;
      expect(confirmBtn.disabled).toBe(true);
      expect(confirmBtn.textContent).toBe('Confirming on-chain…');
      expect(byId(confirmingPrompt, 'btn-pos-init-cancel')).toBeNull();

      const cancelSpy = jest.fn();
      const busyCtx = makeCtx({
        positions: [position],
        keystore: keystoreFixture,
        busy: 'Activating Quantum Key…',
        cancelPendingWalletTx: cancelSpy,
      });
      const busyPrompt = buildPosInitPrompt(busyCtx, market)!;
      const busyText = collectText(busyPrompt);
      expect(busyText).toContain('Confirm in wallet…');
      expect(busyText).not.toMatch(/OP_POS_INIT|0xae100001|UserPosition/i);
      expect(byClass(busyPrompt, 'pos-init-pill')).toHaveLength(0);
      const activateBtn = byId(busyPrompt, 'btn-pos-init-activate')!;
      expect(activateBtn.disabled).toBe(true);
      const cancelBtn = byId(busyPrompt, 'btn-pos-init-cancel')!;
      expect(cancelBtn).toBeTruthy();
      cancelBtn.click();
      expect(cancelSpy).toHaveBeenCalledTimes(1);

      // No keystore gate: opens Quantum Key setup.
      const openSpy = jest.fn();
      const noKeyCtx = makeCtx({ positions: [position], onOpenSettings: openSpy });
      const noKeyPrompt = buildPosInitPrompt(noKeyCtx, market)!;
      expect(collectText(noKeyPrompt)).toContain('Quantum Key required');
      expect(collectText(noKeyPrompt)).toContain('Set up Quantum Key');
      expect(byClass(noKeyPrompt, 'pos-init-pill')).toHaveLength(0);
      byId(noKeyPrompt, 'btn-pos-init-open-key')!.click();
      expect(openSpy).toHaveBeenCalledWith('pq');
    });
  });

  it('tradeView busy status renders once and hides + Advanced parameters when devMode is false', () => {
    const market = DEMO_MARKETS[0]!;
    const makeCtx = (opts: { devMode: boolean; busy?: string | null; cancel?: jest.Mock }) => {
      const state: any = {
        lang: 'en',
        mode: 'demo',
        action: 'supply',
        amountInput: '',
        exitIsCol: true,
        claimIsCol: true,
        oneClickDepositCol: false,
        built: null,
        buildError: null,
        signError: null,
        busy: opts.busy ?? null,
        inlinePqPrompt: false,
        unlockedKeystore: null,
        openPanels: new Set<string>(),
        terminalMoreOpen: false,
        kytScreening: null,
        livePrices: null,
        walletBalances: null,
        guardInput: '',
        recipientInput: '',
        poolAddressInput: '',
        userPositionAddressInput: '',
        userJettonWalletAddressInput: '',
        priceDropPct: 0,
        wasmStatus: 'WASM ready (real aegis_pq_wasm.wasm)',
        localTestApplied: false,
        lastTxSent: false,
        account: null,
      };
      return {
        state,
        t: (key: string) => key,
        tr: (_ru: string, en: string) => en,
        currentMarket: () => market,
        currentMetrics: (m: any) => computeMarketMetrics(m),
        sortedMarkets: () => [market],
        resolveActivePositionRecord: () => null,
        resolveSelectedPoolAddress: () => null,
        walletAddressRaw: () => null,
        walletMode: null,
        walletSendTransaction: null,
        walletConnectedChain: () => null,
        currentNetworkId: () => -239,
        showToast: () => undefined,
        rerender: () => undefined,
        onOpenSettings: () => undefined,
        cancelPendingWalletTx: opts.cancel,
        devModeAvailable: () => opts.devMode,
        nextOpId: () => 1n,
        keystoreVault: null,
        actionDisplayLabel: (action: string) => localizeActionLabel('en', action),
        invalidateDraft: () => undefined,
        presetAmountFor: () => '',
        modalMaxAmount: () => '',
        primaryActionLabel: () => 'Supply',
        onPrimaryAction: () => undefined,
        onTxHistoryLink: () => undefined,
        onResetDraft: () => undefined,
        onPanelToggle: () => undefined,
        onMoreToggle: () => undefined,
        onActionSelect: () => undefined,
      } as unknown as TradeViewContext;
    };

    withFakeDom(() => {
      const cancelSpy = jest.fn();
      const busyLabel = 'Waiting for wallet approval…';
      const prodCard = buildTerminalBuilderCard(
        makeCtx({ devMode: false, busy: busyLabel, cancel: cancelSpy })
      );
      const busyMatches = walkFake(prodCard).filter(
        (node): node is FakeElement =>
          node instanceof FakeElement && collectText(node).includes(busyLabel)
      );
      const statusElements = byClass(prodCard, 'status-line').filter((node) =>
        collectText(node).trim().length > 0
      );
      expect(statusElements).toHaveLength(1);
      expect(collectText(statusElements[0])).toContain(busyLabel);
      expect(busyMatches.length).toBeGreaterThan(0);
      expect(byId(prodCard, 'orderStatusLine')).toBeTruthy();
      expect(collectText(byId(prodCard, 'orderStatusLine'))).toContain(busyLabel);
      expect(byId(prodCard, 'btn-order-cancel-wallet')).toBeTruthy();
      byId(prodCard, 'btn-order-cancel-wallet')!.click();
      expect(cancelSpy).toHaveBeenCalledTimes(1);
      expect(byClass(prodCard, 'toggle-advanced-panel')).toHaveLength(0);
      expect(byId(prodCard, 'toggle-advanced-panel')).toBeNull();

      const devCard = buildTerminalBuilderCard(makeCtx({ devMode: true }));
      expect(byId(devCard, 'toggle-advanced-panel')).toBeTruthy();
    });
  });

  it('appMain prod openSettings(pq) opens Quantum Key modal and does not mount settingsDrawer', () => {
    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    const canStart = appMain.indexOf('function canUseDevMode');
    const canEnd = appMain.indexOf('\nfunction tr', canStart);
    const pqStart = appMain.indexOf('function openPqKeyModal');
    const pqEnd = appMain.indexOf('\nfunction closePqKeyModal', pqStart);
    const openStart = appMain.indexOf('function openSettings(tab?: SettingsTab)');
    const openEnd = appMain.indexOf('\nfunction closeSettings', openStart);
    expect(Math.min(canStart, pqStart, openStart)).toBeGreaterThan(-1);
    expect(Math.min(canEnd, pqEnd, openEnd)).toBeGreaterThan(-1);
    const snippet = [
      appMain.slice(canStart, canEnd),
      appMain.slice(pqStart, pqEnd),
      appMain.slice(openStart, openEnd),
    ]
      .join('\n')
      .replace(/import\.meta\.env\?\.DEV/g, 'undefined')
      .replace('function canUseDevMode(): boolean', 'function canUseDevMode()')
      .replace('function openPqKeyModal(): void', 'function openPqKeyModal()')
      .replace('function openSettings(tab?: SettingsTab): void', 'function openSettings(tab)');

    const state: Record<string, any> = {
      settingsOpen: false,
      settingsTab: 'oracle',
      walletMenuOpen: true,
      inlinePqPrompt: true,
      pqModalOpen: false,
      pqModalError: 'old error',
      pqModalNotice: 'old notice',
      hasStoredKeystore: false,
    };
    const render = jest.fn();
    const sandbox = {
      state,
      render,
      hasLiveStoredKeystore: () => false,
      reconcileAccountPqStateFromChain: () => Promise.resolve(),
      __VITE_ENABLE_DEV_MODE__: 'false',
    };
    const harness = vm.runInNewContext(
      `(function () {
        let pendingFocusId = null;
        ${snippet}
        return { canUseDevMode, openSettings, openPqKeyModal };
      })()`,
      sandbox
    ) as {
      canUseDevMode: () => boolean;
      openSettings: (tab?: string) => void;
      openPqKeyModal: () => void;
    };

    expect(harness.canUseDevMode()).toBe(false);
    harness.openSettings('pq');
    expect(state.pqModalOpen).toBe(true);
    expect(state.pqModalError).toBeNull();
    expect(state.pqModalNotice).toBeNull();
    expect(state.settingsOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);

    // The actual render() stays gated: prod never mounts #settingsDrawer,
    // while an open Quantum Key modal mounts #pqKeyModalBackdrop.
    const renderStart = appMain.indexOf('function render(): void');
    const renderEnd = appMain.indexOf('\nfunction ', renderStart + 1);
    expect(renderStart).toBeGreaterThan(-1);
    const renderSrc = appMain.slice(renderStart, renderEnd);
    expect(renderSrc).toContain(
      'if (state.settingsOpen && canUseDevMode()) shell.append(buildSettingsDrawer());'
    );
    expect(renderSrc).not.toContain('if (state.settingsOpen) shell.append(buildSettingsDrawer());');
    expect(renderSrc).toMatch(
      /if \(state\.pqModalOpen\) \{[\s\S]*pqModal\.id = 'pqKeyModalBackdrop';[\s\S]*document\.body\.appendChild\(pqModal\);/
    );
  });

  it('parseOnchainPqStateResponse and fetchOnchainPqState decode TonAPI getPqState stacks safely', async () => {
    const root = '9b'.repeat(32);
    const stackPayload = {
      success: true,
      exit_code: 0,
      stack: [
        { type: 'num', num: BigInt(`0x${root}`).toString() },
        { type: 'num', num: '0' },
        { type: 'num', num: '12' },
        { type: 'num', num: '-239' },
      ],
    };
    expect(parseOnchainPqStateResponse(stackPayload)).toEqual({
      initialized: true,
      xmssRootHex: root,
      xmssHeight: 12,
      networkId: -239,
    });
    // Leading-zero roots are padded to 64 lowercase hex chars.
    expect(
      parseOnchainPqStateResponse({
        success: true,
        exit_code: 0,
        stack: [
          { type: 'num', num: '0xabcd' },
          { type: 'num', num: '0' },
          { type: 'num', num: '3' },
          { type: 'num', num: '-3' },
        ],
      })
    ).toEqual({
      initialized: true,
      xmssRootHex: `${'0'.repeat(60)}abcd`,
      xmssHeight: 3,
      networkId: -3,
    });
    // Zero root or zero height => not initialized.
    expect(
      parseOnchainPqStateResponse({
        success: true,
        exit_code: 0,
        stack: [
          { type: 'num', num: '0' },
          { type: 'num', num: '0' },
          { type: 'num', num: '12' },
          { type: 'num', num: '-3' },
        ],
      })
    ).toEqual({
      initialized: false,
      xmssRootHex: '0'.repeat(64),
      xmssHeight: 12,
      networkId: -3,
    });
    expect(
      parseOnchainPqStateResponse({
        success: true,
        exit_code: 0,
        stack: [
          { type: 'num', num: `0x${root}` },
          { type: 'num', num: '0' },
          { type: 'num', num: '0' },
          { type: 'num', num: '-3' },
        ],
      })?.initialized
    ).toBe(false);
    // Malformed envelope => null; malformed fields degrade safely.
    expect(parseOnchainPqStateResponse(null)).toBeNull();
    expect(
      parseOnchainPqStateResponse({ success: false, exit_code: 0, stack: stackPayload.stack })
    ).toBeNull();
    expect(
      parseOnchainPqStateResponse({ success: true, exit_code: 1, stack: stackPayload.stack })
    ).toBeNull();
    expect(parseOnchainPqStateResponse({ success: true, exit_code: 0, stack: [] })).toBeNull();
    expect(
      parseOnchainPqStateResponse({
        success: true,
        exit_code: 0,
        stack: [{}, {}, {}, {}],
      })
    ).toEqual({ initialized: false, xmssRootHex: null, xmssHeight: 0, networkId: null });

    const positionAddress = `0:${'63'.repeat(32)}`;
    expect(onchainPqStateUrl('testnet', positionAddress)).toBe(
      `https://testnet.tonapi.io/v2/blockchain/accounts/${encodeURIComponent(positionAddress)}/methods/getPqState`
    );
    expect(onchainPqStateUrl('mainnet', positionAddress)).toBe(
      `https://tonapi.io/v2/blockchain/accounts/${encodeURIComponent(positionAddress)}/methods/getPqState`
    );
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      calls.push(String(input));
      return {
        ok: true,
        status: 200,
        json: async () => stackPayload,
      } as unknown as Response;
    }) as unknown as typeof fetch;
    await expect(
      fetchOnchainPqState({ network: 'mainnet', positionAddress, fetchImpl })
    ).resolves.toEqual({
      initialized: true,
      xmssRootHex: root,
      xmssHeight: 12,
      networkId: -239,
    });
    expect(calls[0]).toBe(
      `https://tonapi.io/v2/blockchain/accounts/${encodeURIComponent(positionAddress)}/methods/getPqState`
    );
    // Never throws on HTTP / parse / network failures.
    const httpFail = (async () => ({
      ok: false,
      status: 500,
      json: async () => ({}),
    })) as unknown as typeof fetch;
    await expect(
      fetchOnchainPqState({ network: 'testnet', positionAddress, fetchImpl: httpFail })
    ).resolves.toBeNull();
    const parseFail = (async () => ({
      ok: true,
      status: 200,
      json: async () => {
        throw new Error('bad json');
      },
    })) as unknown as typeof fetch;
    await expect(
      fetchOnchainPqState({ network: 'testnet', positionAddress, fetchImpl: parseFail })
    ).resolves.toBeNull();
    const networkFail = (async () => {
      throw new Error('network down');
    }) as unknown as typeof fetch;
    await expect(
      fetchOnchainPqState({ network: 'testnet', positionAddress, fetchImpl: networkFail })
    ).resolves.toBeNull();
    const blankFetch = jest.fn();
    await expect(
      fetchOnchainPqState({
        network: 'mainnet',
        positionAddress: '   ',
        fetchImpl: blankFetch as unknown as typeof fetch,
      })
    ).resolves.toBeNull();
    expect(blankFetch).not.toHaveBeenCalled();
  });

  it('friendlyWalletError strips SDK noise and maps not-sent errors cleanly', () => {
    expect(
      friendlyWalletError(
        new Error(
          '[TON_CONNECT_SDK_ERROR] TonConnectUIError: TON Connect transaction failed: Transaction was not sent'
        )
      )
    ).toBe('Transaction was not sent. Check your wallet and try again.');
    expect(
      friendlyWalletError(
        new Error('[TON_CONNECT_SDK_ERROR] Transaction was not sent'),
        (_ru, en) => `RU:${en}`
      )
    ).toBe('RU:Transaction was not sent. Check your wallet and try again.');
    const generic = friendlyWalletError(
      new Error(
        '[TON_CONNECT_SDK_ERROR] TonConnectUIError: TON Connect transaction failed: Wallet declined the request'
      )
    );
    expect(generic).toBe('Wallet declined the request');
    expect(generic).not.toMatch(
      /TON_CONNECT_SDK_ERROR|TonConnectUIError|TON Connect transaction failed/
    );
    expect(friendlyWalletError('')).toContain('Transaction could not be sent');
  });

  it('activatePqKeyOnChain: confirming guard, instant poll hook & already-active recovery', async () => {
    const positionAddress = `0:${'63'.repeat(32)}`;
    const poolAddress = `0:${'61'.repeat(32)}`;
    const ownerRaw = `0:${'55'.repeat(32)}`;
    const market = { ...DEMO_MARKETS[0]!, activePoolAddr: poolAddress };
    const keystore = {
      public: {
        root_hex: 'ab'.repeat(32),
        pk_seed_hex: 'cd'.repeat(32),
        height: 12,
      },
    };
    const makeCtx = (
      opts: {
        sendFn?: jest.Mock;
        confirming?: boolean;
        verify?: (address: string) => Promise<boolean>;
        onSubmitted?: (address: string) => void;
      } = {}
    ) => {
      const positions = [
        {
          marketId: 0,
          marketName: 'TON / USDT',
          colAmount: '0',
          supAmount: '0',
          debtAmount: '0',
          healthFactor: 1,
          pendingWdCol: '0',
          pendingWdSup: '0',
          positionAddress,
          poolAddress,
          isSunset: false,
          pqInitialized: false,
        },
      ];
      const state: any = {
        mode: 'testnet',
        action: 'borrow',
        userPositionAddressInput: '',
        walletMode: 'tonconnect',
        busy: null,
        signError: null,
        buildError: null,
        walletNotice: null,
        inlinePqPrompt: false,
        unlockedKeystore: keystore,
        account: {
          address: ownerRaw,
          xmssHeight: 0,
          xmssRootHex: '',
          positions,
        },
        selectedMarketId: 0,
        sessionFlowsUsd: {},
        sessionTxHistory: [],
      };
      const toasts: string[] = [];
      const ctx: any = {
        state,
        tr: (_ru: string, en: string) => en,
        t: (key: string) => key,
        walletAddressRaw: () => ownerRaw,
        resolveSelectedPoolAddress: () => poolAddress,
        resolveActivePositionRecord: (marketId: number) =>
          (state.account?.positions ?? []).find((p: any) => p.marketId === marketId) ?? null,
        keystoreVault: null,
        currentNetworkId: () => -3,
        walletMode: 'tonconnect',
        walletSendTransaction: opts.sendFn ?? jest.fn().mockResolvedValue(undefined),
        walletConnectedChain: () => '-3',
        showToast: (message: string) => {
          toasts.push(message);
        },
        rerender: () => undefined,
        onOpenSettings: () => undefined,
        nextOpId: () => 1n,
        fetchAccount: jest.fn().mockResolvedValue(undefined),
        refreshWalletAfterSend: jest.fn().mockResolvedValue(undefined),
        isPosInitConfirming: () => opts.confirming === true,
        onPosInitSubmitted: opts.onSubmitted,
        verifyPosInitOnChain: opts.verify,
      };
      return { ctx: ctx as TradeViewContext, state, toasts };
    };

    // Clicking again while confirming is a no-op and never sends a duplicate tx.
    const guardedSend = jest.fn().mockResolvedValue(undefined);
    const guarded = makeCtx({
      sendFn: guardedSend,
      confirming: true,
      onSubmitted: jest.fn(),
    });
    await activatePqKeyOnChain(guarded.ctx, market);
    expect(guardedSend).not.toHaveBeenCalled();
    expect(guarded.state.signError).toBeNull();

    // Successful send invokes onPosInitSubmitted right away with the position address.
    const submitted: string[] = [];
    const sentOk = makeCtx({ onSubmitted: (address) => submitted.push(address) });
    await activatePqKeyOnChain(sentOk.ctx, market);
    expect(submitted).toEqual([positionAddress]);
    expect(sentOk.state.signError).toBeNull();
    expect(sentOk.state.busy).toBeNull();

    // Wallet error after broadcast: verify on-chain => already active, no error, clean toast.
    const alreadyVerify = jest.fn().mockResolvedValue(true);
    const already = makeCtx({
      sendFn: jest
        .fn()
        .mockRejectedValue(new Error('[TON_CONNECT_SDK_ERROR] Transaction was not sent')),
      verify: alreadyVerify,
    });
    await activatePqKeyOnChain(already.ctx, market);
    expect(alreadyVerify).toHaveBeenCalledWith(positionAddress);
    expect(already.state.signError).toBeNull();
    expect(already.state.busy).toBeNull();
    expect(already.toasts).toContain('Quantum Key is already active on this market');

    // Not active => friendly error (never raw SDK noise).
    const failed = makeCtx({
      sendFn: jest.fn().mockRejectedValue(
        new Error(
          '[TON_CONNECT_SDK_ERROR] TonConnectUIError: TON Connect transaction failed: Transaction was not sent'
        )
      ),
      verify: jest.fn().mockResolvedValue(false),
    });
    await activatePqKeyOnChain(failed.ctx, market);
    expect(failed.state.signError).toBe(
      'Transaction was not sent. Check your wallet and try again.'
    );
    expect(failed.state.busy).toBeNull();
  });

  it('consumer modal sources stay solid-filled: no shield icon, no pills, no nested accordion', () => {
    const pqSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/pqKeyModal.ts'),
      'utf8'
    );
    const recoverySrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/recoveryModal.ts'),
      'utf8'
    );
    const tradeSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/tradeView.ts'),
      'utf8'
    );
    const css = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/app.css'), 'utf8');
    expect(pqSrc).not.toContain('pq-modal-icon');
    expect(pqSrc).not.toContain('buildQuantumShieldSvg');
    expect(pqSrc).not.toContain('pqKeyAdvancedToggle');
    expect(pqSrc).not.toContain('pq-status-pill');
    expect(recoverySrc).not.toContain('recovery-modal-icon');
    expect(recoverySrc).not.toContain('buildRecoveryIconSvg');
    expect(tradeSrc).not.toContain('pos-init-pill');
    expect(css).not.toContain('.pq-modal-icon');
    expect(css).not.toContain('.pos-init-pill');
    expect(css).not.toContain('.pq-advanced-panel');
    for (const surface of ['#111318', '#171a23', '#1a1e28', '#f4f4f6', '#1f2430', '#22171b']) {
      expect(css).toContain(surface);
    }
    expect(css).toContain('background: #151822');
    expect(css).toContain('z-index: 190');
    expect(css).toContain('z-index: 200');
  });

  it('appMain wires instant on-chain PQ confirmation helpers and pending state', () => {
    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    expect(appMain).toContain('pendingPosInitConfirm');
    expect(appMain).toContain('function reconcileAccountPqStateFromChain');
    expect(appMain).toContain('function startPosInitConfirmationPoll');
    expect(appMain).toContain('POS_INIT_PROBE_COOLDOWN_MS = 8_000');
    expect(appMain).toContain('POS_INIT_POLL_INTERVAL_MS = 3_000');
    expect(appMain).toContain('POS_INIT_POLL_MAX_ATTEMPTS = 15');
    expect(appMain).toContain('isPosInitConfirming');
    expect(appMain).toContain('onPosInitSubmitted');
    expect(appMain).toContain('verifyPosInitOnChain');
    expect(appMain).toContain('fetchOnchainPqState');
    expect(appMain).toContain('Quantum Key activated');
  });
});

describe('Wave 8 consumer UX, wallet pending state & production network switcher', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');
  class FakeTextNode {
    constructor(readonly text: string) {}
  }
  class FakeElement {
    id = '';
    className = '';
    textContent = '';
    disabled = false;
    type = '';
    title = '';
    href = '';
    target = '';
    rel = '';
    value = '';
    hidden = false;
    dataset: Record<string, string> = {};
    children: Array<FakeElement | FakeTextNode | string> = [];
    private attributes = new Map<string, string>();
    private listeners = new Map<string, Array<(event: any) => void>>();
    tagName: string;
    classList = {
      add: (cls: string): void => {
        if (!this.className.split(/\s+/).includes(cls)) {
          this.className = `${this.className} ${cls}`.trim();
        }
      },
      remove: (cls: string): void => {
        this.className = this.className
          .split(/\s+/)
          .filter((c) => c && c !== cls)
          .join(' ');
      },
      contains: (cls: string): boolean => this.className.split(/\s+/).includes(cls),
    };
    constructor(tag: string, className = '', text = '') {
      this.tagName = tag.toUpperCase();
      this.className = className;
      this.textContent = text;
    }
    get firstChild(): FakeElement | FakeTextNode | string | null {
      return this.children.length > 0 ? this.children[0]! : null;
    }
    append(...nodes: Array<FakeElement | FakeTextNode | string | null | undefined | false>): void {
      for (const node of nodes) {
        if (node === null || node === undefined || node === false) continue;
        this.children.push(node);
      }
    }
    appendChild(node: FakeElement | FakeTextNode | string): unknown {
      this.children.push(node);
      return node;
    }
    removeChild(node: FakeElement | FakeTextNode | string): unknown {
      const index = this.children.indexOf(node);
      if (index >= 0) this.children.splice(index, 1);
      return node;
    }
    replaceChildren(...nodes: Array<FakeElement | FakeTextNode | string | null | undefined | false>): void {
      this.children = [];
      this.append(...nodes);
    }
    setAttribute(name: string, value: string): void {
      this.attributes.set(name, String(value));
    }
    getAttribute(name: string): string | null {
      return this.attributes.get(name) ?? null;
    }
    addEventListener(type: string, fn: (event: any) => void): void {
      const current = this.listeners.get(type) ?? [];
      current.push(fn);
      this.listeners.set(type, current);
    }
    dispatch(type: string, event: any): void {
      for (const fn of [...(this.listeners.get(type) ?? [])]) fn(event);
    }
    click(): void {
      if (this.disabled) return;
      this.dispatch('click', {
        type: 'click',
        target: this,
        currentTarget: this,
        preventDefault(): void {},
        stopPropagation(): void {},
      });
    }
  }

  const withFakeDom = <T>(fn: () => T): T => {
    const previousDocument = (globalThis as { document?: unknown }).document;
    const previousHtml = {
      HTMLElement: (globalThis as any).HTMLElement,
      HTMLInputElement: (globalThis as any).HTMLInputElement,
      HTMLButtonElement: (globalThis as any).HTMLButtonElement,
      HTMLAnchorElement: (globalThis as any).HTMLAnchorElement,
    };
    const body = new FakeElement('body');
    const createElement = (tag: string): FakeElement => new FakeElement(tag);
    (globalThis as any).document = {
      body,
      createElement,
      createElementNS: (_ns: string, tag: string) => createElement(tag),
      createTextNode: (text: string) => new FakeTextNode(text),
      getElementById: () => null,
      querySelector: () => null,
      querySelectorAll: () => [],
    };
    (globalThis as any).HTMLElement = FakeElement;
    (globalThis as any).HTMLInputElement = FakeElement;
    (globalThis as any).HTMLButtonElement = FakeElement;
    (globalThis as any).HTMLAnchorElement = FakeElement;
    try {
      return fn();
    } finally {
      if (previousDocument === undefined) delete (globalThis as { document?: unknown }).document;
      else (globalThis as { document?: unknown }).document = previousDocument;
      for (const [key, value] of Object.entries(previousHtml)) {
        if (value === undefined) delete (globalThis as any)[key];
        else (globalThis as any)[key] = value;
      }
    }
  };

  const walk = (node: unknown, out: unknown[] = []): unknown[] => {
    out.push(node);
    if (node instanceof FakeElement) {
      for (const child of node.children) walk(child, out);
    }
    return out;
  };
  const collectText = (node: unknown): string => {
    if (node instanceof FakeTextNode) return node.text;
    if (typeof node === 'string') return node;
    if (node instanceof FakeElement) {
      let out = node.textContent ?? '';
      for (const child of node.children) out += collectText(child);
      return out;
    }
    return '';
  };
  const byId = (root: unknown, id: string): FakeElement | null => {
    for (const node of walk(root)) {
      if (node instanceof FakeElement && node.id === id) return node;
    }
    return null;
  };

  it('dom: buildChevronSvg uses gl.svg calligraphic path with single ink-chevron class', () => {
    withFakeDom(() => {
      const svg = buildChevronSvg() as unknown as FakeElement;
      expect(svg.getAttribute('viewBox')).toBe('200 220 680 640');
      expect(svg.getAttribute('fill')).toBe('currentColor');
      expect(svg.getAttribute('class')).toBe('ink-chevron');
      const nodes = walk(svg).filter((node): node is FakeElement => node instanceof FakeElement);
      expect(nodes.some((node) => node.tagName === 'STYLE')).toBe(false);
      expect(svg.children.filter((child) => child instanceof FakeElement)).toHaveLength(1);
      const chevronPath = svg.children[0] as FakeElement;
      expect(chevronPath.tagName).toBe('PATH');
      const d = chevronPath.getAttribute('d') ?? '';
      expect(d).toMatch(/^M353\.593 322\.322 C559\.477 553\.272/);
      expect(d).toContain('C971.816 14.963 817.422 816.501 557.565 827.702');
      expect(d.endsWith('Z')).toBe(true);
      expect(d.length).toBeGreaterThan(150);

      expect((buildChevronSvg('ink-chevron') as unknown as FakeElement).getAttribute('class')).toBe(
        'ink-chevron'
      );
      expect(
        (buildChevronSvg('foo ink-chevron bar') as unknown as FakeElement).getAttribute('class')
      ).toBe('foo ink-chevron bar');
      expect((buildChevronSvg('pair-chevron') as unknown as FakeElement).getAttribute('class')).toBe(
        'ink-chevron pair-chevron'
      );
      const domSrc = fs.readFileSync(path.join(tmaRoot, 'src/app/dom.ts'), 'utf8');
      expect(domSrc).not.toContain('<style');
      expect(domSrc).not.toContain('200 220 680 640" fill="none');
    });
  });

  it('dom: buildSettingsGearSvg and buildArrowSvg ship exact ink paths without style/stroke', () => {
    withFakeDom(() => {
      const gear = buildSettingsGearSvg() as unknown as FakeElement;
      expect(gear.getAttribute('viewBox')).toBe('60 60 960 960');
      expect(gear.getAttribute('width')).toBe('15');
      expect(gear.getAttribute('height')).toBe('15');
      expect(gear.getAttribute('fill')).toBe('currentColor');
      expect(gear.getAttribute('class')).toBe('ink-gear');
      expect(gear.children.filter((child) => child instanceof FakeElement)).toHaveLength(1);
      const gearPath = gear.children[0] as FakeElement;
      expect(gearPath.tagName).toBe('PATH');
      expect(gearPath.getAttribute('fill-rule')).toBe('evenodd');
      expect(gearPath.getAttribute('d')).toMatch(/^M408\.411 99\.321/);
      expect((buildSettingsGearSvg('ink-gear') as unknown as FakeElement).getAttribute('class')).toBe(
        'ink-gear'
      );
      expect(
        (buildSettingsGearSvg('chart-gear ink-gear') as unknown as FakeElement).getAttribute('class')
      ).toBe('chart-gear ink-gear');
      expect(
        (buildSettingsGearSvg('chart-gear') as unknown as FakeElement).getAttribute('class')
      ).toBe('ink-gear chart-gear');

      const arrow = buildArrowSvg() as unknown as FakeElement;
      expect(arrow.getAttribute('viewBox')).toBe('150 125 775 775');
      expect(arrow.getAttribute('width')).toBe('12');
      expect(arrow.getAttribute('height')).toBe('12');
      expect(arrow.getAttribute('fill')).toBe('currentColor');
      expect(arrow.getAttribute('aria-hidden')).toBe('true');
      expect(arrow.getAttribute('class')).toBe('ink-arrow');
      const arrowNodes = walk(arrow).filter(
        (node): node is FakeElement => node instanceof FakeElement
      );
      expect(arrowNodes.some((node) => node.tagName === 'STYLE')).toBe(false);
      expect(arrowNodes.every((node) => node.getAttribute('stroke') === null)).toBe(true);
      expect(arrow.children.filter((child) => child instanceof FakeElement)).toHaveLength(2);
      const [path1, path2] = arrow.children as FakeElement[];
      expect(path1!.getAttribute('d')).toBe(
        'M745.095 547.702 C756.332 324.408 764.301 331.912 758.169 324.807 C750.881 316.361 758.086 324.183 548.538 319.92 C272.3 314.3 837.672 183.395 896.204 205.694 C924.531 259.043 730.528 837.15 745.095 547.702 Z'
      );
      expect(path2!.getAttribute('d')).toBe(
        'M834.816 275.227 C782.818 206.9 600.18 381.012 481.462 490.173 C403.488 561.87 177.676 820.217 177.676 820.217 C177.676 820.217 908.401 371.918 834.816 275.227 Z'
      );
      expect((buildArrowSvg('right') as unknown as FakeElement).getAttribute('class')).toBe(
        'ink-arrow ink-arrow-right'
      );
      expect(
        (buildArrowSvg('up-right', 'ink-arrow') as unknown as FakeElement).getAttribute('class')
      ).toBe('ink-arrow');
      expect(
        (buildArrowSvg('up-right', 'foo ink-arrow bar') as unknown as FakeElement).getAttribute(
          'class'
        )
      ).toBe('foo ink-arrow bar');
      expect(
        (buildArrowSvg('right', 'ink-arrow ink-arrow-right foo') as unknown as FakeElement).getAttribute(
          'class'
        )
      ).toBe('ink-arrow ink-arrow-right foo');
      expect(
        (buildArrowSvg('right', 'foo') as unknown as FakeElement).getAttribute('class')
      ).toBe('ink-arrow ink-arrow-right foo');
      expect(
        (buildArrowSvg('up-right', 'foo') as unknown as FakeElement).getAttribute('class')
      ).toBe('ink-arrow foo');

      for (const cssPath of ['src/app.css', 'src/styles.css']) {
        const css = fs.readFileSync(path.join(tmaRoot, cssPath), 'utf8');
        expect(css).toMatch(/\.ink-arrow\s*\{[^}]*width:\s*11px/s);
        expect(css).toMatch(/\.ink-arrow\s*\{[^}]*vertical-align:\s*-0\.1em/s);
        expect(css).toMatch(/\.ink-arrow\.ink-arrow-right\s*\{[^}]*transform:\s*rotate\(40deg\)/s);
        expect(css).not.toMatch(/\.ink-arrow\.ink-arrow-right\s*\{[^}]*transform:\s*rotate\(45deg\)/s);
        let depth = 0;
        for (const ch of css) {
          if (ch === '{') depth += 1;
          else if (ch === '}') depth -= 1;
          expect(depth).toBeGreaterThanOrEqual(0);
        }
        expect(depth).toBe(0);
        const zIndexes = [...css.matchAll(/z-index:\s*(\d+)/g)].map((m) => Number(m[1]));
        expect(Math.max(...zIndexes)).toBeLessThanOrEqual(300);
        if (cssPath === 'src/app.css') {
          const toastZ = /\.toast-pill\s*\{[^}]*z-index:\s*(\d+)/.exec(css);
          expect(Number(toastZ?.[1])).toBe(300);
        }
      }
      const stylesCss = fs.readFileSync(path.join(tmaRoot, 'src/styles.css'), 'utf8');
      expect(stylesCss).toMatch(
        /\.module-link\s*\{[^}]*display:\s*inline-flex[^}]*align-items:\s*center[^}]*gap:\s*6px/s
      );
    });
  });

  it('marketsView: buildMarketRow renders marketId 3 metadata without RangeError', () => {
    withFakeDom(() => {
      const market = {
        ...DEMO_MARKETS[0]!,
        marketId: 3,
        name: 'STON / USDT',
        colSymbol: 'STON',
        loanSymbol: 'USDT',
        colDecimals: 9,
        loanDecimals: 6,
        oraclePriceUsd: undefined,
        pairPrice: undefined,
      };
      const metrics = computeMarketMetrics(market);
      expect(metrics.oracleColPriceUsd).toBe(0);
      expect(metrics.oracleLoanPriceUsd).toBe(1);
      const ctx = {
        state: {
          lang: 'en',
          mode: 'mainnet',
          selectedMarketId: 3,
          marketFilter: 'ALL',
          marketSearch: '',
          marketSortKey: 'tvl',
          marketSortDir: -1,
          account: null,
          accountError: null,
          livePrices: null,
          livePriceHistory: {},
          demoSimulateUpgrade: false,
          registry: null,
          sessionFlowsUsd: {},
        },
        t: (key: string) => key,
        tr: (_ru: string, en: string) => en,
        sortedMarkets: () => [market],
        currentMarket: () => market,
        currentMetrics: (m: any) => computeMarketMetrics(m),
        resolveActivePositionRecord: () => null,
        liveHfValue: () => null,
        onOpenTrade: jest.fn(),
        onOpenMigration: jest.fn(),
      } as unknown as MarketsViewContext;
      const row = buildMarketRow(ctx, market) as unknown as FakeElement;
      expect(row.dataset.marketId).toBe('3');
      expect(collectText(row)).toContain('STON/USDT');
      expect(collectText(row)).toContain('USDT');
      expect(row.children.length).toBeGreaterThan(0);
    });
  });

  function makeBalanceCtx(overrides: Record<string, unknown> = {}) {
    const market = DEMO_MARKETS[0]!;
    const state: any = {
      lang: 'en',
      mode: 'mainnet',
      route: 'trade',
      selectedMarketId: market.marketId,
      action: 'supply',
      amountInput: '150',
      exitIsCol: true,
      claimIsCol: true,
      oneClickDepositCol: false,
      livePrices: {
        TON: { priceUsd: 5 },
        tsTON: { priceUsd: 5.5 },
        USDT: { priceUsd: 1 },
      },
      livePriceHistory: {},
      realPoolHistory: {},
      walletBalances: {
        address: '0:abc',
        ton: 10,
        usdt: 100,
        tston: 0,
        source: 'tonapi',
        fetchedAtSec: 1,
      },
      account: null,
      pendingTradeTx: null,
      ...overrides,
    };
    const ctx: any = {
      state,
      t: (key: string) => key,
      tr: (_ru: string, en: string) => en,
      currentMarket: () => market,
      currentMetrics: (m: any) => computeMarketMetrics(m),
      resolveActivePositionRecord: () => null,
      walletAddressRaw: () => '0:abc',
      sortedMarkets: () => [market],
    };
    return ctx as TradeViewContext;
  }

  it('tradeView: checkAmountAgainstAvailableBalance blocks over-balance, allows valid, skips claim/loading', () => {
    const market = DEMO_MARKETS[0]!;
    const over = checkAmountAgainstAvailableBalance(makeBalanceCtx(), market);
    expect(over.insufficient).toBe(true);
    expect(over.availableText).toContain('USDT');
    expect(over.message).toContain('Insufficient USDT balance');

    const atLimit = checkAmountAgainstAvailableBalance(
      makeBalanceCtx({ amountInput: '100' }),
      market
    );
    expect(atLimit.insufficient).toBe(false);
    expect(atLimit.message).toBeNull();

    const valid = checkAmountAgainstAvailableBalance(
      makeBalanceCtx({ amountInput: '42.5' }),
      market
    );
    expect(valid.insufficient).toBe(false);

    const claim = checkAmountAgainstAvailableBalance(
      makeBalanceCtx({ action: 'claim_refund', amountInput: '999999', walletBalances: null }),
      market
    );
    expect(claim.insufficient).toBe(false);

    const loading = checkAmountAgainstAvailableBalance(
      makeBalanceCtx({ walletBalances: null }),
      market
    );
    expect(loading.insufficient).toBe(false);

    const missing = checkAmountAgainstAvailableBalance(
      makeBalanceCtx({ walletBalances: undefined }),
      market
    );
    expect(missing.insufficient).toBe(false);
  });

  function makeBuilderCtx(
    overrides: Record<string, unknown> = {},
    extraCtx: Record<string, unknown> = {}
  ): TradeViewContext {
    const market = DEMO_MARKETS[0]!;
    const state: any = {
      lang: 'en',
      mode: 'demo',
      route: 'trade',
      selectedMarketId: market.marketId,
      action: 'supply',
      amountInput: '100',
      exitIsCol: true,
      claimIsCol: true,
      oneClickDepositCol: false,
      built: null,
      buildError: null,
      signError: null,
      busy: null,
      inlinePqPrompt: false,
      unlockedKeystore: null,
      openPanels: new Set<string>(),
      terminalMoreOpen: false,
      kytScreening: null,
      livePrices: null,
      livePriceHistory: {},
      realPoolHistory: {},
      walletBalances: null,
      guardInput: '',
      recipientInput: '',
      poolAddressInput: '',
      userPositionAddressInput: '',
      userJettonWalletAddressInput: '',
      wtonMasterInput: '',
      priceDropPct: 0,
      wasmStatus: 'WASM ready (real aegis_pq_wasm.wasm)',
      localTestApplied: false,
      lastTxSent: false,
      account: null,
      pendingTradeTx: null,
      ...overrides,
    };
    return {
      state,
      t: (key: string) => key,
      tr: (_ru: string, en: string) => en,
      currentMarket: () => market,
      currentMetrics: (m: any) => computeMarketMetrics(m),
      sortedMarkets: () => [market],
      resolveActivePositionRecord: () => null,
      resolveSelectedPoolAddress: () => null,
      walletAddressRaw: () => null,
      walletMode: null,
      walletSendTransaction: null,
      walletConnectedChain: () => null,
      currentNetworkId: () => -239,
      showToast: () => undefined,
      rerender: jest.fn(),
      onOpenSettings: () => undefined,
      cancelPendingWalletTx: () => undefined,
      devModeAvailable: () => false,
      nextOpId: () => 1n,
      keystoreVault: null,
      actionDisplayLabel: (action: string) => localizeActionLabel('en', action),
      invalidateDraft: jest.fn(),
      presetAmountFor: () => '',
      modalMaxAmount: () => '',
      primaryActionLabel: () => 'Supply',
      onPrimaryAction: () => undefined,
      onTxHistoryLink: () => undefined,
      onResetDraft: () => undefined,
      onPanelToggle: () => undefined,
      onMoreToggle: () => undefined,
      onActionSelect: () => undefined,
      onDismissPendingTradeTx: () => undefined,
      ...extraCtx,
    } as unknown as TradeViewContext;
  }

  it('tradeView: PendingTradeTx anti-double-submit blocks within 15s, expires, and clears on edit/dismiss', () => {
    withFakeDom(() => {
      const pending: {
        marketId: number;
        action: 'supply';
        amountInput: string;
        amountLabel: string;
        sentAtMs: number;
        explorerUrl: string;
      } = {
        marketId: 0,
        action: 'supply',
        amountInput: '100',
        amountLabel: '100 USDT',
        sentAtMs: Date.now(),
        explorerUrl: 'https://tonviewer.com/abc',
      };
      const onDismiss = jest.fn();
      const ctx = makeBuilderCtx({ pendingTradeTx: { ...pending } });
      (ctx as any).onDismissPendingTradeTx = () => {
        ctx.state.pendingTradeTx = null;
        onDismiss();
      };
      const card = buildTerminalBuilderCard(ctx);
      expect(byId(card, 'pendingTradeTxBanner')).not.toBeNull();
      expect(byId(card, 'orderPrimaryCta')!.disabled).toBe(true);

      byId(card, 'btnDismissPendingTradeTx')!.click();
      expect(ctx.state.pendingTradeTx).toBeNull();
      expect(onDismiss).toHaveBeenCalledTimes(1);

      // Editing the amount clears the pending marker (allows a new attempt).
      ctx.state.pendingTradeTx = { ...pending };
      const editableCard = buildTerminalBuilderCard(ctx);
      const amountInput = byId(editableCard, 'amount-input')!;
      amountInput.value = '101';
      amountInput.dispatch('input', { target: amountInput });
      expect(ctx.state.pendingTradeTx).toBeNull();
      expect(ctx.state.amountInput).toBe('101');

      // Older than 15s no longer blocks resubmission.
      const expiredCtx = makeBuilderCtx({
        pendingTradeTx: { ...pending, sentAtMs: Date.now() - 16_000 },
      });
      const expiredCard = buildTerminalBuilderCard(expiredCtx);
      expect(byId(expiredCard, 'orderPrimaryCta')!.disabled).toBe(false);

      // Different amount/action does not match the pending fingerprint.
      const changedCtx = makeBuilderCtx({
        pendingTradeTx: { ...pending, amountInput: '99' },
      });
      const changedCard = buildTerminalBuilderCard(changedCtx);
      expect(byId(changedCard, 'orderPrimaryCta')!.disabled).toBe(false);
    });
  });

  it('walletAdapter: hasPendingTransaction returns false while idle', () => {
    const adapter = createWalletAdapter({ win: {} });
    expect(adapter.hasPendingTransaction()).toBe(false);
  });

  it('appMain prod bottomNetworkBtn toggles networkPopover (Testnet/Mainnet) without settingsDrawer', () => {
    const appMain = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
    const canStart = appMain.indexOf('function canUseDevMode');
    const canEnd = appMain.indexOf('\nfunction tr', canStart);
    const popStart = appMain.indexOf('function buildNetworkPopover');
    const popEnd = appMain.indexOf('\nfunction buildBottomBar', popStart);
    const barStart = popEnd;
    const barEnd = appMain.indexOf('\nfunction buildSettingsDrawer', barStart);
    expect(Math.min(canStart, popStart, barStart)).toBeGreaterThan(-1);
    const snippet = [
      appMain.slice(canStart, canEnd),
      appMain.slice(popStart, popEnd),
      appMain.slice(barStart, barEnd),
    ]
      .join('\n')
      .replace(/import\.meta\.env\?\.DEV/g, 'undefined')
      .replace('function canUseDevMode(): boolean', 'function canUseDevMode()')
      .replace('function buildNetworkPopover(): HTMLElement', 'function buildNetworkPopover()')
      .replace('function buildBottomBar(): HTMLElement', 'function buildBottomBar()')
      .replace('const options: Array<[UiMode, string]> = [', 'const options = [');

    const state: Record<string, any> = {
      mode: 'mainnet',
      networkMenuOpen: false,
      walletMenuOpen: true,
      pairDropdownOpen: true,
      chartOpenPopover: 'tf',
      settingsOpen: false,
      registryConfigured: false,
      health: { epochId: '1' },
      marketsResp: null,
      livePrices: null,
      healthState: 'ready',
      demoSimulateUpgrade: false,
      settingsTab: 'network',
    };
    const openSettings = jest.fn(() => {
      state.settingsOpen = true;
    });
    const render = jest.fn();
    const sandbox = {
      state,
      render,
      openSettings,
      __VITE_ENABLE_DEV_MODE__: 'false',
      el: (tag: string, className?: string, text?: string) =>
        new FakeElement(tag, className ?? '', text ?? ''),
      button: (text: string, className?: string, id?: string) => {
        const node = new FakeElement('button', className ?? '', text);
        if (id) node.id = id;
        return node;
      },
      buildArrowSvg: () => new FakeElement('svg'),
      buildChevronSvg: () => new FakeElement('svg'),
      buildTokenIcon: () => new FakeElement('span'),
      displayTokenSymbol: (symbol: string) => symbol,
      tonPriceUsd: () => 5,
      fmtPriceUsd: () => '$5.00',
      totalTvlUsd: () => 100,
      formatUsd: () => '$100',
      PREVIEW_BADGE_LABEL: 'PREVIEW',
      PREVIEW_CAPTION: 'Preview mode',
      t: (key: string) => key,
      bottomNetworkLabel: () => 'Network online',
      resolveCanonicalSiteHref: () => 'https://tinta.inf-dev.org/',
    };
    const harness = vm.runInNewContext(
      `(function () {
        let pendingFocusId = null;
        ${snippet}
        return { canUseDevMode, buildBottomBar, buildNetworkPopover };
      })()`,
      sandbox
    ) as {
      canUseDevMode: () => boolean;
      buildBottomBar: () => FakeElement;
      buildNetworkPopover: () => FakeElement;
    };

    expect(harness.canUseDevMode()).toBe(false);
    const bar = harness.buildBottomBar();
    const networkBtn = byId(bar, 'bottomNetworkBtn');
    expect(networkBtn).not.toBeNull();
    expect(networkBtn!.getAttribute('aria-controls')).toBe('networkPopover');
    expect(byId(bar, 'settingsDrawer')).toBeNull();

    networkBtn!.click();
    expect(state.networkMenuOpen).toBe(true);
    expect(state.walletMenuOpen).toBe(false);
    expect(state.pairDropdownOpen).toBe(false);
    expect(state.chartOpenPopover).toBeNull();
    expect(render).toHaveBeenCalledTimes(1);
    expect(openSettings).not.toHaveBeenCalled();
    expect(state.settingsOpen).toBe(false);

    const openBar = harness.buildBottomBar();
    const popover = byId(openBar, 'networkPopover');
    expect(popover).not.toBeNull();
    expect(collectText(popover)).toContain('Testnet');
    expect(collectText(popover)).toContain('Mainnet');
    expect(byId(openBar, 'settingsDrawer')).toBeNull();

    networkBtn!.click();
    expect(state.networkMenuOpen).toBe(false);
    expect(state.settingsOpen).toBe(false);
  });

  it('appMain: accountNotice banner is hidden when state.route is swap', () => {
    const appMain = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
    const renderStart = appMain.indexOf('function render(): void');
    const renderEnd = appMain.indexOf('\nfunction ', renderStart + 1);
    expect(renderStart).toBeGreaterThan(-1);
    const renderSrc = appMain.slice(renderStart, renderEnd);
    expect(renderSrc).toContain("if (state.accountNotice && state.route !== 'swap')");
    expect(renderSrc).not.toContain('if (state.accountNotice) {');
  });
});

describe('Wave 9 TMA remediation: marketId 0..31, STON pricing and wallet masters', () => {
  const baseMarket = DEMO_MARKETS[0]!;
  const marketForId = (marketId: number) => ({
    ...DEMO_MARKETS_RESPONSE.markets[0]!,
    marketId,
    name: `Market ${marketId}`,
  });

  it('parseMarketsResponse requires canonical 0,1,2 and accepts unique extra markets 3..31', () => {
    const extra = {
      ...DEMO_MARKETS_RESPONSE,
      markets: [
        ...DEMO_MARKETS_RESPONSE.markets,
        {
          ...marketForId(3),
          name: 'STON / USDT',
          colSymbol: 'STON',
          loanSymbol: 'USDT',
          colDecimals: 9,
          loanDecimals: 6,
        },
        marketForId(31),
        marketForId(17),
      ],
    };
    const parsed = parseMarketsResponse(extra);
    expect(parsed.markets.map((m) => m.marketId)).toEqual([0, 1, 2, 3, 31, 17]);
    expect(parsed.markets[3]).toMatchObject({
      colSymbol: 'STON',
      loanSymbol: 'USDT',
      colDecimals: 9,
      loanDecimals: 6,
    });

    // Max 32 markets (0..31) is accepted.
    const maxMarkets = {
      ...DEMO_MARKETS_RESPONSE,
      markets: Array.from({ length: 32 }, (_, id) => marketForId(id)),
    };
    expect(parseMarketsResponse(maxMarkets).markets).toHaveLength(32);

    // Missing any canonical market id is rejected.
    expect(() =>
      parseMarketsResponse({
        ...DEMO_MARKETS_RESPONSE,
        markets: [marketForId(0), marketForId(1), marketForId(3)],
      })
    ).toThrow(/missing marketId 2/);
    expect(() =>
      parseMarketsResponse({
        ...DEMO_MARKETS_RESPONSE,
        markets: [marketForId(1), marketForId(2), marketForId(3)],
      })
    ).toThrow(/missing marketId 0/);

    // Duplicate extra or canonical ids are rejected.
    expect(() =>
      parseMarketsResponse({
        ...DEMO_MARKETS_RESPONSE,
        markets: [
          ...DEMO_MARKETS_RESPONSE.markets,
          marketForId(3),
          marketForId(3),
        ],
      })
    ).toThrow(/duplicate marketId 3/);

    // More than 32 markets (marketId 32 is outside 0..31) is rejected.
    expect(() =>
      parseMarketsResponse({
        ...DEMO_MARKETS_RESPONSE,
        markets: Array.from({ length: 33 }, (_, id) => marketForId(id)),
      })
    ).toThrow(/at most 32 markets/);
    expect(() =>
      parseMarketsResponse({
        ...DEMO_MARKETS_RESPONSE,
        markets: [
          ...DEMO_MARKETS_RESPONSE.markets,
          marketForId(32),
        ],
      })
    ).toThrow(/marketId must be <= 31/);
  });

  it('computeMarketMetrics never falls back to Market 0 $5/$1 prices for marketId 3', () => {
    const market3 = {
      ...baseMarket,
      marketId: 3,
      name: 'STON / USDT',
      colSymbol: 'STON',
      loanSymbol: 'USDT',
      colDecimals: 9,
      loanDecimals: 6,
      oraclePriceUsd: undefined,
      pairPrice: undefined,
    };
    const metrics = computeMarketMetrics(market3);
    expect(metrics.oracleLoanPriceUsd).toBe(1);
    expect(metrics.oracleColPriceUsd).toBe(0);
    expect(metrics.oraclePairPrice).toBe(0);
    expect(metrics.tvlUsd).toBeCloseTo(metrics.tvlTokens, 6);
    expect(metrics.tvlUsd).not.toBeCloseTo(metrics.tvlTokens * 5, 3);

    const unknownLoan = computeMarketMetrics({
      ...market3,
      loanSymbol: 'STON',
      oraclePriceUsd: undefined,
      pairPrice: undefined,
    });
    expect(unknownLoan.oracleLoanPriceUsd).toBe(0);
    expect(unknownLoan.oracleColPriceUsd).toBe(0);
    expect(unknownLoan.oraclePairPrice).toBe(0);
    expect(unknownLoan.tvlUsd).toBe(0);

    const explicit = computeMarketMetrics({
      ...market3,
      oraclePriceUsd: 0.3,
      pairPrice: 0.3,
    });
    expect(explicit.oracleLoanPriceUsd).toBe(1);
    expect(explicit.oracleColPriceUsd).toBe(0.3);
    expect(explicit.oraclePairPrice).toBe(0.3);

    const pairOnly = computeMarketMetrics({
      ...market3,
      oraclePriceUsd: undefined,
      pairPrice: 0.3,
    });
    expect(pairOnly.oracleLoanPriceUsd).toBe(1);
    expect(pairOnly.oracleColPriceUsd).toBe(0.3);
    expect(pairOnly.oraclePairPrice).toBe(0.3);

    // Known markets keep their calibrated defaults.
    const withoutOracleFields = {
      ...DEMO_MARKETS[0]!,
      oraclePriceUsd: undefined,
      pairPrice: undefined,
    };
    expect(computeMarketMetrics(withoutOracleFields).oracleColPriceUsd).toBe(5.0);
    expect(computeMarketMetrics(withoutOracleFields).oracleLoanPriceUsd).toBe(1.0);
  });

  it('projectQuickYield resolves metadata decimals for marketId 3 without TON price fallback', () => {
    const market3Ston = {
      ...baseMarket,
      marketId: 3,
      name: 'STON / STON',
      colSymbol: 'STON',
      loanSymbol: 'STON',
      colDecimals: 9,
      loanDecimals: 9,
      sTotal: '2450000000000000',
      bTotal: '1820000000000000',
      rReserve: '0',
      oraclePriceUsd: 0.3,
      pairPrice: 1,
    };
    const metrics = computeMarketMetrics(market3Ston);
    expect(metrics.oracleLoanPriceUsd).toBe(0);
    expect(metrics.oracleColPriceUsd).toBe(0.3);
    expect(metrics.tvlUsd).toBe(0);
    const projection = projectQuickYield(market3Ston, metrics, 1_000);
    expect(projection.suppliedTokens).toBeCloseTo(2_450_000, 6);
    expect(projection.borrowedTokens).toBeCloseTo(1_820_000, 6);
    expect(projection.yearlyTokens).toBeGreaterThan(0);
    expect(projection.yearlyUsd).toBe(0);

    // Explicit telemetry decimals win over symbol defaults.
    const market3Usde = {
      ...market3Ston,
      loanSymbol: 'USDe',
      loanDecimals: 8,
      sTotal: '245000000000000',
      bTotal: '182000000000000',
      oraclePriceUsd: 1,
      pairPrice: 1,
    };
    const metricsUsde = computeMarketMetrics(market3Usde);
    expect(metricsUsde.tvlTokens).toBeCloseTo(2_450_000, 6);
    const projectionUsde = projectQuickYield(market3Usde, metricsUsde, 1_000);
    expect(projectionUsde.suppliedTokens).toBeCloseTo(2_450_000, 6);
    expect(projectionUsde.borrowedTokens).toBeCloseTo(1_820_000, 6);

    // USDe without metadata still resolves to 6 decimals (not TON default).
    const marketUsdeDefault = {
      ...baseMarket,
      marketId: 3,
      colSymbol: 'STON',
      loanSymbol: 'USDe',
      colDecimals: undefined,
      loanDecimals: undefined,
      sTotal: '2450000000000',
      bTotal: '1820000000000',
      rReserve: '0',
      oraclePriceUsd: 1,
      pairPrice: 1,
    };
    const metricsDefault = computeMarketMetrics(marketUsdeDefault);
    expect(metricsDefault.tvlTokens).toBeCloseTo(2_450_000, 6);
  });

  it('resolveWalletJettonMasters includes stonMaster only when a STON market is loaded', () => {
    const stonMaster = `0:${'ab'.repeat(32)}`;
    const usdtMaster = `0:${'cd'.repeat(32)}`;
    const withoutSton = resolveWalletJettonMasters(DEMO_MARKETS);
    expect(withoutSton).toEqual({
      usdtMaster: DEMO_MARKETS[0]!.loanJettonMaster,
      tstonMaster: DEMO_MARKETS[1]!.colJettonMaster,
    });
    expect(Object.prototype.hasOwnProperty.call(withoutSton, 'stonMaster')).toBe(false);
    expect(resolveWalletJettonMasters(null)).toEqual({ usdtMaster: null, tstonMaster: null });

    const withSton = resolveWalletJettonMasters([
      {
        colSymbol: 'STON',
        loanSymbol: 'USDT',
        colJettonMaster: stonMaster,
        loanJettonMaster: usdtMaster,
      },
    ]);
    expect(withSton).toEqual({
      usdtMaster,
      tstonMaster: null,
      stonMaster,
    });

    const loanSideSton = resolveWalletJettonMasters([
      { colSymbol: 'tsTON', loanSymbol: 'STON', loanJettonMaster: stonMaster },
    ]);
    expect(loanSideSton.stonMaster).toBe(stonMaster);

    const stonWithoutMaster = resolveWalletJettonMasters([
      {
        colSymbol: 'STON',
        loanSymbol: 'USDT',
        colJettonMaster: '',
        loanJettonMaster: usdtMaster,
      },
    ]);
    expect(stonWithoutMaster).toEqual({ usdtMaster, tstonMaster: null });
    expect(Object.prototype.hasOwnProperty.call(stonWithoutMaster, 'stonMaster')).toBe(false);
  });
});
