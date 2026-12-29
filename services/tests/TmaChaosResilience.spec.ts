/**
 * Wave 4B — TMA State-Machine & Network Chaos Test Suite.
 *
 * Deterministic chaos/resilience coverage for the TMA:
 *   1. out-of-order async responses after mainnet/testnet, custom-indexer-URL,
 *      market and wallet switches (stale cross-origin/cross-wallet isolation);
 *   2. tandem indexer + TonAPI/network failure chaos (corrupt JSON, HTML error
 *      pages, HTTP 500/502/503/429, timeout deadlines, L1 corroboration,
 *      wallet-balance fallback, market-activity empty-capped fallthrough);
 *   3. oracle dual-proof chaos including max(epochAge, sampleAge) conservative
 *      band parity with the on-chain verifier;
 *   4. PQ vault / transaction contention, mid-flight draft mutation, deadline
 *      fail-closed and pending-send snapshot stability;
 *   5. lifecycle/cleanup sanity (pagehide shader/interval/listener/password
 *      DOM cleanup, zero lingering timers).
 *
 * All network I/O is mocked (no real sockets) and all clocks/deferred promises
 * are deterministic.
 */
import * as fs from 'fs';
import * as path from 'path';
import { Address, beginCell, Cell } from '@ton/core';
import {
  AegisIndexerClient,
  DEMO_MARKETS,
  IndexerApiError,
  buildDemoOracleDualProof,
  type MarketTelemetry,
  type OracleDualProof,
} from '../src/tma/src/apiClient';
import {
  clearOnchainMarketHistoryCache,
  createTradeActions,
  ensureOnchainMarketHistory,
  getOnchainMarketHistoryState,
  prepareBuildParams,
  validateOracleProofFreshness,
  type TradeViewContext,
} from '../src/tma/src/app/tradeView';
import {
  fetchOnchainPqState,
  fetchTonApiMarketHistoryResult,
  onchainIndexerMarketActivityUrl,
  onchainIndexerPqStateUrl,
  onchainMarketEventsUrl,
  onchainPqStateUrl,
  type OnchainNetwork,
} from '../src/tma/src/app/onchainHistory';
import {
  clearLivePricesCache,
  fetchLivePairPriceHistory,
  fetchWalletTokenBalances,
} from '../src/tma/src/livePrices';
import * as livePricesModule from '../src/tma/src/livePrices';
import {
  actionApplyCustomUrl,
  actionFetchAccount,
  actionMigrationTonConnectSend,
  actionRefreshLivePrices,
  actionReloadData,
  type SettingsPanelsContext,
} from '../src/tma/src/app/settingsPanels';
import {
  buildMigrationStep1ExitTx,
  buildMigrationStep2DepositTx,
  isMigrationDeadlineExpired,
  type MigrationDraftSnapshot,
} from '../src/tma/src/migrationPanel';
import {
  AEGIS_KEYSTORE_LOCK_NAME,
  KeystoreLockUnavailableError,
  StaleKeystoreError,
  AegisPqKeystoreVault,
  createAegisPqKeystore,
  saveAegisPqKeystoreToVaultLocked,
  signWithAegisPqKeystoreFromVault,
  withAegisKeystoreLock,
  type AegisPqKeystoreV1,
  type AegisWasmLike,
  type StorageLike,
} from '../src/tma/src/pqKeystore';
import * as pqKeystoreModule from '../src/tma/src/pqKeystore';
import { createKeystoreAutoLock } from '../src/tma/src/app/keystoreAutoLock';
import { initAsciiShader } from '../src/tma/src/asciiShader';
import { buildTransaction, type BuiltTransaction } from '../src/tma/src/txBuilder';
import { computeMarketMetrics } from '../src/tma/src/apiClient';

const tmaRoot = path.resolve(__dirname, '../src/tma');
const mainSrc = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
const appMainSrc = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
const tradeSrc = fs.readFileSync(path.join(tmaRoot, 'src/app/tradeView.ts'), 'utf8');
const settingsSrc = fs.readFileSync(path.join(tmaRoot, 'src/app/settingsPanels.ts'), 'utf8');

const WAD = 1_000_000_000_000_000_000n;
const ROOT_HEX = '9b'.repeat(32);
const POSITION_ADDRESS = `0:${'b'.repeat(64)}`;
const POOL_ADDRESS = `0:${'c'.repeat(64)}`;
const WALLET_ADDRESS = `0:${'a'.repeat(64)}`;
const USDT_RAW =
  '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
const TSTON_RAW =
  '0:bdf3fa8098d129b54b4f73b5bac5d1e1fd91eb054169c3916dfc8ccd536d1000';
const STON_RAW =
  '0:3690254dc15b2297610cda60744a45f2b710aa4234b89adb630e99d79b01bd4f';
const MARKET_META = {
  colSymbol: 'GRAM',
  loanSymbol: 'USDT',
  colJettonMaster: `0:${'1'.repeat(64)}`,
  loanJettonMaster: `0:${'2'.repeat(64)}`,
};

const ownerAddr = new Address(0, Buffer.from('55'.repeat(32), 'hex'));
const ownerRaw = ownerAddr.toRawString();
const recipientAddr = new Address(0, Buffer.from('56'.repeat(32), 'hex'));
const v1PoolAddr = new Address(0, Buffer.from('61'.repeat(32), 'hex'));
const v2PoolAddr = new Address(0, Buffer.from('62'.repeat(32), 'hex'));
const positionAddr = new Address(0, Buffer.from('63'.repeat(32), 'hex'));
const userJettonWalletAddr = new Address(0, Buffer.from('64'.repeat(32), 'hex'));
const PASS = 'wave4b-chaos-test-passphrase';

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(times = 12): Promise<void> {
  for (let i = 0; i < times; i++) await Promise.resolve();
}

function sliceBetween(source: string, startMarker: string, endMarker: string): string {
  const start = source.indexOf(startMarker);
  expect(start).toBeGreaterThan(-1);
  const end = source.indexOf(endMarker, start);
  expect(end).toBeGreaterThan(start);
  return source.slice(start, end);
}

function apiResponse(
  body: unknown,
  init: { status?: number; ok?: boolean } = {}
): {
  ok: boolean;
  status: number;
  text: () => Promise<string>;
  json: () => Promise<unknown>;
} {
  const status = init.status ?? 200;
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return {
    ok: init.ok ?? (status >= 200 && status < 300),
    status,
    text: async () => text,
    json: async () => (typeof body === 'string' ? JSON.parse(text) : body),
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as unknown as Response;
}

function textJsonResponse(body: string, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => JSON.parse(body),
  } as unknown as Response;
}

function brokenJsonResponse(status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => {
      throw new SyntaxError('Unexpected end of JSON input');
    },
  } as unknown as Response;
}

/** HTTP 200 HTML error page that fails JSON decoding. */
function textJsonHtml(): Response {
  return brokenJsonResponse(200);
}

/** HTTP 502 HTML gateway error page. */
function textHtml502(): Response {
  return brokenJsonResponse(502);
}

const NOW_VALID_UNTIL = Math.floor(Date.now() / 1000) + 3600;

/** Fetch mock that only rejects when its AbortSignal fires (like real fetch). */
function hangingAbortFetch(urls: string[], signals: Array<AbortSignal | undefined>): typeof fetch {
  return ((input: unknown, init?: { signal?: AbortSignal }) => {
    const url = String(input);
    urls.push(url);
    const signal = init?.signal;
    signals.push(signal);
    return new Promise((_, reject) => {
      if (!signal) return;
      if (signal.aborted) {
        reject(new Error('aborted'));
        return;
      }
      signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
    });
  }) as unknown as typeof fetch;
}

class MemoryStorage implements StorageLike {
  readonly items = new Map<string, string>();
  getItem(key: string): string | null {
    return this.items.has(key) ? this.items.get(key)! : null;
  }
  setItem(key: string, value: string): void {
    this.items.set(key, value);
  }
  removeItem(key: string): void {
    this.items.delete(key);
  }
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

function installSerialLocks(): { calls: string[] } {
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
  return { calls };
}

function fakeWasm(): AegisWasmLike {
  return {
    computeXmssRoot: (params) => {
      const out = new Uint8Array(32);
      out.fill((params.masterSeed[0] ?? 0x11) ^ (params.pkSeed[0] ?? 0x22) ^ params.height);
      out[0] = params.masterSeed[0] ?? 0x11;
      return out;
    },
    msgHash: (params) => {
      const out = new Uint8Array(32);
      out.fill(params.leafIdx & 0xff);
      return out;
    },
    signWots: (params) => ({
      leafIdx: params.leafIdx,
      validUntil: params.validUntil ?? 0,
      counter: 1,
      msgHash: params.msgHash,
      chains: Array.from({ length: 136 }, () => new Uint8Array(32)),
      authPath: Array.from({ length: params.height }, () => new Uint8Array(32)),
      signature: new Uint8Array(64),
    }),
    verifyWots: () => true,
  };
}

async function makeKeystore(seed = 0x41, height = 4): Promise<AegisPqKeystoreV1> {
  return createAegisPqKeystore({
    masterSeed: new Uint8Array(32).fill(seed),
    pkSeed: new Uint8Array(32).fill(seed + 1),
    height,
    passphrase: PASS,
    wasm: fakeWasm(),
  });
}

function makeLivePricesSnapshot() {
  const nowSec = Math.floor(Date.now() / 1000);
  const entry = (symbol: string, priceUsd: number) => ({
    symbol,
    priceUsd,
    diff24hPct: null,
    diff7dPct: null,
    diff30dPct: null,
    sources: ['tonapi'],
    updatedAtSec: nowSec,
  });
  return {
    TON: entry('TON', 5),
    tsTON: entry('tsTON', 5),
    USDT: entry('USDT', 1),
    tstonPerTon: 1,
    sourcesUsed: ['tonapi'],
    fetchedAtSec: nowSec,
  } as any;
}

function makePositionRecord() {
  return {
    marketId: 0,
    marketName: DEMO_MARKETS[0]!.name,
    colAmount: '1000000000000000',
    supAmount: '0',
    debtAmount: '0',
    healthFactor: 3,
    pendingWdCol: '0',
    pendingWdSup: '0',
    positionAddress: positionAddr.toRawString(),
    poolAddress: POOL_ADDRESS,
    isSunset: false,
    pqInitialized: true,
  };
}

function makeDemoTradeCtx(
  overrides: {
    state?: Record<string, unknown>;
    ctx?: Record<string, unknown>;
  } = {}
): { ctx: TradeViewContext; state: any; market: MarketTelemetry } {
  const market = { ...DEMO_MARKETS[0]! } as MarketTelemetry;
  const record = makePositionRecord();
  const state: any = {
    lang: 'en',
    mode: 'demo',
    route: 'trade',
    selectedMarketId: 0,
    action: 'borrow',
    amountInput: '1',
    guardInput: '0',
    recipientInput: '',
    userPositionAddressInput: '',
    userJettonWalletAddressInput: '',
    wtonMasterInput: '',
    poolAddressInput: '',
    exitIsCol: true,
    claimIsCol: true,
    oneClickDepositCol: false,
    selectedSlot: 0,
    terminalMoreOpen: false,
    inlinePqPrompt: false,
    openPanels: new Set<string>(),
    busy: null,
    built: null,
    buildError: null,
    signError: null,
    signErrorText: null,
    lastSign: null,
    hasStoredKeystore: false,
    unlockedKeystore: null,
    unlockedPassphrase: '',
    unlockedPassphraseKey: null,
    ksStatus: '',
    ksStatusKind: 'info',
    account: { address: ownerRaw, positions: [record] },
    kytScreening: null,
    livePrices: makeLivePricesSnapshot(),
    livePriceHistory: {},
    realPoolHistory: {},
    sessionFlowsUsd: {},
    sessionTxHistory: [],
    lastTxSent: false,
    pendingTradeTx: null,
    localTestApplied: false,
    irmUtilPct: null,
    localLedger: { ton: 1000, usdt: 100000, tston: 1000, ston: 1000, positions: {} },
    walletBalances: {
      address: ownerRaw,
      ton: 1000,
      usdt: 100000,
      tston: 1000,
      ston: 1000,
      source: 'tonapi',
      fetchedAtSec: Math.floor(Date.now() / 1000),
    },
    devModeUnlocked: true,
    chartMetric: 'price',
    tradeChartMode: 'price',
    chartTimeframe: '7d',
    chartLineStyle: 'area',
    chartLogScale: false,
    chartShowVolume: true,
    chartShowGrid: true,
    chartShowLastLine: true,
    chartShowMa7: false,
    chartShowEma20: false,
    chartViewStart: null,
    chartViewEnd: null,
    chartOpenPopover: null,
    chartHoverNormX: null,
    tradeBottomTab: 'position',
    pairDropdownOpen: false,
    pqModalOpen: false,
    recoveryModalOpen: false,
    ...overrides.state,
  };
  const ctx: any = {
    state,
    t: (key: string) => key,
    tr: (_ru: string, en: string) => en,
    sortedMarkets: () => [market],
    currentMarket: () => market,
    currentMetrics: (m: MarketTelemetry) => computeMarketMetrics(m),
    resolveActivePositionRecord: () => record,
    resolveSelectedPoolAddress: () => POOL_ADDRESS,
    ownerRaw: () => ownerRaw,
    fetchOracleDualProof: async () => buildDemoOracleDualProof(0),
    currentNetworkId: () => -3,
    hasLiveStoredKeystore: () => false,
    copyText: async () => true,
    showToast: jest.fn(),
    rerender: jest.fn(),
    invalidateDraft: jest.fn(),
    actionDisplayLabel: (a: string) => a,
    onActionSelect: jest.fn(),
    onMoreToggle: jest.fn(),
    onPanelToggle: jest.fn(),
    onPrimaryAction: jest.fn(),
    onInlinePqSubmit: jest.fn(),
    onCancelInlinePq: jest.fn(),
    onClaimRefund: jest.fn(),
    onResetDraft: jest.fn(),
    onTxHistoryLink: jest.fn(),
    onOpenTrade: jest.fn(),
    onPairDropdownToggle: jest.fn(),
    onChartModeSelect: jest.fn(),
    onTimeframeSelect: jest.fn(),
    onBottomTabSelect: jest.fn(),
    onSelectSlot: jest.fn(),
    slotLeafNext: () => 0,
    modalMaxAmount: () => '100',
    presetAmountFor: () => '25',
    primaryActionLabel: () => 'Borrow',
    buildPostTradeHfDelta: () => '—',
    onOpenSettings: jest.fn(),
    onOpenPqModal: jest.fn(),
    keystoreVault: null,
    runKytScreenedAction: async (
      _actors: unknown,
      _label: unknown,
      action: () => Promise<unknown> | unknown
    ) => ({ allowed: true, result: await action() }),
    fetchAccount: async () => undefined,
    nextOpId: () => 1n,
    syncLeafTrackerFromKeystore: jest.fn(),
    reconcileKeystoreFromVault: () => null,
    setPendingFocus: jest.fn(),
    openWalletModal: jest.fn(),
    createEncryptedKeystore: async () => undefined,
    unlockKeystore: async () => undefined,
    walletAddressRaw: () => ownerRaw,
    walletMode: 'watch',
    walletSendTransaction: null,
    walletConnectedChain: () => '-3',
    isTestWallet: () => false,
    isLocalLoopback: () => false,
    isLocalTestMode: () => false,
    applyLocalTestAction: () => ({ applied: false, reason: 'stub' }),
    refreshWalletAfterSend: async () => undefined,
    onChartPopoverToggle: jest.fn(),
    onChartLineStyleSelect: jest.fn(),
    onChartOptionToggle: jest.fn(),
    onChartResetView: jest.fn(),
    ...overrides.ctx,
  };
  return { ctx: ctx as TradeViewContext, state, market };
}

let nextBuiltOpId = 900n;
function makeSignedSupplyBuilt(): BuiltTransaction {
  nextBuiltOpId += 1n;
  return {
    action: 'supply',
    actionLabel: 'Supply',
    marketId: 0,
    marketName: DEMO_MARKETS[0]!.name,
    opcode: 0,
    opcodeHex: '0x0',
    subOp: null,
    subOpHex: null,
    opId: nextBuiltOpId,
    payloadCell: beginCell().endCell(),
    cell: beginCell().endCell(),
    payloadHash: new Uint8Array(32),
    payloadHashHex: '00'.repeat(32),
    bocHex: '00',
    bocBase64: 'AA==',
    attachedTonNano: 1_000_000n,
    attachedTon: '0.001',
    gasFloorNano: 1n,
    gasFloor: '0',
    requiresPqSignature: false,
    signed: true,
    isPreview: false,
    breakdown: [],
    pqMessage: null,
    owner: ownerAddr,
    recipient: ownerAddr,
    poolAddress: null,
    userPositionAddress: positionAddr,
    userJettonWalletAddress: userJettonWalletAddr,
    wtonMasterAddress: null,
    oneClickDepositCol: false,
    oneClickWtonSubOp: null,
    destinationAddress: userJettonWalletAddr,
    amount: 1_000_000n,
    shares: null,
    leafIdx: null,
    validUntil: null,
    isCol: null,
    oracleProofPlaceholder: false,
  } as BuiltTransaction;
}

function makeSettingsCtx(
  overrides: {
    state?: Record<string, unknown>;
    ctx?: Record<string, unknown>;
    wallet?: string | null;
    gen?: number;
  } = {}
): {
  ctx: SettingsPanelsContext;
  state: any;
  setWallet: (value: string | null) => void;
  setGen: (value: number) => void;
} {
  let wallet = overrides.wallet ?? null;
  let gen = overrides.gen ?? 0;
  const state: any = {
    mode: 'mainnet',
    client: null,
    busy: null,
    loading: false,
    health: null,
    healthState: 'loading',
    healthError: null,
    dataError: null,
    marketsResp: null,
    registry: null,
    registryConfigured: null,
    registryError: null,
    account: null,
    accountError: null,
    accountNotice: null,
    kytScreening: null,
    kytWidgetResult: null,
    kytError: null,
    livePrices: null,
    livePriceHistory: {},
    walletBalances: null,
    localLedger: null,
    migrationStep1: null,
    migrationStep2: null,
    migrationStep1Sent: false,
    migrationStep2Sent: false,
    migrationError: null,
    migrationMarketId: null,
    selectedMarketId: 0,
    customUrl: '',
    devModeUnlocked: true,
    built: null,
    buildError: null,
    signError: null,
    lastTxSent: false,
    localTestApplied: false,
    swap: {
      quoteGeneration: 3,
      simulation: { old: true },
      simulationError: 'old',
      simulationLoading: true,
      receipt: { old: true },
      busy: true,
      quoteStatusNotice: 'old',
      quoteRefreshPending: true,
    },
    pqModalOpen: false,
    recoveryModalOpen: false,
    ...overrides.state,
  };
  const ctx: any = {
    state,
    t: (key: string) => key,
    tr: (_ru: string, en: string) => en,
    rerender: jest.fn(),
    showToast: jest.fn(),
    walletAddressRaw: () => wallet,
    walletGeneration: () => gen,
    localTestAccountFor: () => null,
    devModeAvailable: () => true,
    disconnectDemoWallet: jest.fn(),
    currentNetworkId: () => (state.mode === 'testnet' ? -3 : -239),
    ...overrides.ctx,
  };
  return {
    ctx: ctx as SettingsPanelsContext,
    state,
    setWallet: (value) => {
      wallet = value;
    },
    setGen: (value) => {
      gen = value;
    },
  };
}

// ---------------------------------------------------------------------------
// Shared oracle proof cell builders
// ---------------------------------------------------------------------------

function makeProofCell(
  feedId: number,
  priceWad: bigint,
  sigmaWad: bigint,
  sampleTs: number,
  steps = 0
): Cell {
  const b = beginCell()
    .storeUint(feedId, 16)
    .storeUint(priceWad, 128)
    .storeUint(sigmaWad, 128)
    .storeUint(sampleTs, 32)
    .storeUint(steps, 8);
  if (steps > 0) {
    let pathCell: Cell | null = null;
    const chunks: number[] = [];
    for (let remaining = steps; remaining > 0; remaining -= 3) {
      chunks.push(Math.min(3, remaining));
    }
    for (let c = chunks.length - 1; c >= 0; c--) {
      const path = beginCell().storeUint(chunks[c]!, 8);
      for (let i = 0; i < chunks[c]!; i++) {
        path.storeBit(i % 2 === 0);
        path.storeBuffer(Buffer.alloc(32, i + c + 1));
      }
      if (pathCell) path.storeRef(pathCell);
      pathCell = path.endCell();
    }
    b.storeRef(pathCell!);
  }
  return b.endCell();
}

function makeDualProof(
  col: { feedId: number; priceWad: bigint; sigmaWad: bigint; sampleTs: number },
  loan: { feedId: number; priceWad: bigint; sigmaWad: bigint; sampleTs: number }
): Cell {
  return beginCell()
    .storeRef(makeProofCell(col.feedId, col.priceWad, col.sigmaWad, col.sampleTs))
    .storeRef(makeProofCell(loan.feedId, loan.priceWad, loan.sigmaWad, loan.sampleTs))
    .endCell();
}

function makeOracleProof(
  opts: {
    marketId?: number;
    epochId?: string;
    epochRootHex?: string;
    colFeedId?: number;
    loanFeedId?: number;
    colPriceWad?: bigint;
    loanPriceWad?: bigint;
    colSigmaWad?: bigint;
    loanSigmaWad?: bigint;
    colSampleTs?: number;
    loanSampleTs?: number;
    sampleTs?: number;
    dualProofCell?: Cell;
  } = {}
): OracleDualProof {
  const epochTs = opts.colSampleTs ?? 1_800_000_000;
  const colSampleTs = opts.colSampleTs ?? epochTs;
  const loanSampleTs = opts.loanSampleTs ?? colSampleTs;
  const colFeedId = opts.colFeedId ?? 0;
  const loanFeedId = opts.loanFeedId ?? 1;
  const colPriceWad = opts.colPriceWad ?? 5n * WAD;
  const loanPriceWad = opts.loanPriceWad ?? WAD;
  const colSigmaWad = opts.colSigmaWad ?? WAD / 100n;
  const loanSigmaWad = opts.loanSigmaWad ?? WAD / 1000n;
  const dual =
    opts.dualProofCell ??
    makeDualProof(
      {
        feedId: colFeedId,
        priceWad: colPriceWad,
        sigmaWad: colSigmaWad,
        sampleTs: colSampleTs,
      },
      {
        feedId: loanFeedId,
        priceWad: loanPriceWad,
        sigmaWad: loanSigmaWad,
        sampleTs: loanSampleTs,
      }
    );
  return {
    marketId: opts.marketId ?? 0,
    epochId: opts.epochId ?? '1',
    epochRootHex: opts.epochRootHex ?? 'aa'.repeat(32),
    colFeedId,
    loanFeedId,
    colPriceWad: colPriceWad.toString(),
    loanPriceWad: loanPriceWad.toString(),
    sampleTs: opts.sampleTs ?? Math.max(colSampleTs, loanSampleTs),
    dualProofBocBase64: dual.toBoc().toString('base64'),
    dualProofCell: dual,
  };
}

// ---------------------------------------------------------------------------
// Shared PQ state fixtures
// ---------------------------------------------------------------------------

function zeroSlots() {
  return [0, 1, 2, 3].map((slot) => ({
    slot,
    nextLeaf: 0,
    bitmap: '0x0000000000000000',
  }));
}

function indexerPqState(overrides: Record<string, unknown> = {}) {
  return {
    network: 'mainnet',
    initialized: true,
    xmssRootHex: ROOT_HEX,
    xmssHeight: 12,
    networkId: -239,
    slots: zeroSlots(),
    ...overrides,
  };
}

function tonApiPqStateStackWithSlots(
  slots: Array<{ nextLeaf: number; bitmap: string }>,
  opts: { rootHex?: string; height?: number; networkId?: number } = {}
) {
  const rootHex = opts.rootHex ?? ROOT_HEX;
  const height = opts.height ?? 12;
  const networkId = opts.networkId ?? -239;
  const num = (v: bigint | number | string) => ({
    type: 'num',
    num: typeof v === 'bigint' ? v.toString() : String(v),
  });
  return {
    success: true,
    exit_code: 0,
    stack: [
      num(BigInt(`0x${rootHex}`)),
      num(0),
      num(height),
      num(networkId),
      num(0),
      ...slots.flatMap((slot) => [num(slot.nextLeaf), num(BigInt(slot.bitmap))]),
    ],
  };
}

function sampleActivityEntry(index: number) {
  const txHash = String(index).padStart(64, 'a');
  return {
    eventId: `ev-${index}`,
    timestampSec: 1_700_001_000 - index,
    actionLabel: 'Supply',
    amountText: '12.5 USDT',
    success: true,
    pending: false,
    txHash,
    explorerUrl: `https://tonviewer.com/transaction/${txHash}`,
    direction: 'inflow',
    amountNum: 12.5,
    tokenSymbol: 'USDT',
    actorAddress: WALLET_ADDRESS,
    actorExplorerUrl: `https://tonviewer.com/address/${encodeURIComponent(WALLET_ADDRESS)}`,
  };
}

function tonApiSupplyEvents(nextFrom: number | string = 0) {
  return {
    events: [
      {
        event_id: '1'.repeat(64),
        timestamp: 1_700_000_100,
        actions: [
          {
            type: 'SmartContractExec',
            status: 'ok',
            SmartContractExec: { operation: '0xae200001' },
            base_transactions: ['e'.repeat(64)],
          },
          {
            type: 'JettonMint',
            status: 'ok',
            JettonMint: {
              amount: '5000000',
              jetton: {
                address: MARKET_META.loanJettonMaster,
                decimals: 6,
                symbol: 'USDT',
              },
            },
          },
        ],
      },
    ],
    next_from: nextFrom,
  };
}

afterEach(() => {
  clearLivePricesCache();
  clearOnchainMarketHistoryCache();
  jest.useRealTimers();
  jest.restoreAllMocks();
  restoreTestNavigator();
});

// ===========================================================================
// 1. Out-of-order async & rapid state switching
// ===========================================================================
describe('Wave 4B chaos — out-of-order async and rapid state switching', () => {
  function makeAccountClient(label: string, deferredPositions: { promise: Promise<unknown> }) {
    return {
      mode: 'live' as const,
      baseUrl: `https://${label}.example`,
      getPositions: jest.fn(() => deferredPositions.promise),
    };
  }

  it('discards delayed account responses after mainnet↔testnet switch, custom URL change and wallet change', async () => {
    const scenarios: Array<{
      label: string;
      mutate: (
        harness: ReturnType<typeof makeSettingsCtx>,
        clientB: unknown
      ) => void;
    }> = [
      {
        label: 'mainnet->testnet switch (client + generation bumped)',
        mutate: (h, clientB) => {
          h.state.mode = 'testnet';
          h.state.client = clientB;
          h.setGen(1);
        },
      },
      {
        label: 'custom indexer URL change (client identity changed)',
        mutate: (h, clientB) => {
          h.state.client = clientB;
        },
      },
      {
        label: 'wallet change (wallet + generation bumped)',
        mutate: (h) => {
          h.setWallet(`0:${'77'.repeat(32)}`);
          h.setGen(1);
        },
      },
    ];

    for (const scenario of scenarios) {
      const pending = deferred<{ address: string; positions: unknown[] }>();
      clearLivePricesCache();
      const clientA = makeAccountClient('a', pending);
      const clientB = {
        mode: 'live' as const,
        baseUrl: 'https://b.example',
        getPositions: jest.fn(async () => ({ address: WALLET_ADDRESS, positions: [] })),
      };
      const h = makeSettingsCtx({
        wallet: WALLET_ADDRESS,
        gen: 0,
        state: { client: clientA, account: null },
      });
      const task = actionFetchAccount(h.ctx);
      scenario.mutate(h, clientB);
      pending.resolve({ address: WALLET_ADDRESS, positions: [{ marketId: 0 }] as any[] });
      await task;
      expect({ label: scenario.label, account: h.state.account }).toEqual({
        label: scenario.label,
        account: null,
      });
    }
  });

  it('discards stale 404 position errors after wallet switch (no cross-wallet error/notice pollution)', async () => {
    const pending = deferred<never>();
    const clientA = makeAccountClient('a', pending);
    const h = makeSettingsCtx({
      wallet: WALLET_ADDRESS,
      gen: 0,
      state: { client: clientA, account: null, accountError: null, accountNotice: null },
    });
    const task = actionFetchAccount(h.ctx);
    h.setWallet(`0:${'88'.repeat(32)}`);
    h.setGen(1);
    pending.reject(new IndexerApiError('HTTP 404 position_not_found', 'not_found', 404, 'position_not_found'));
    await task;
    expect(h.state.account).toBeNull();
    expect(h.state.accountError).toBeNull();
    expect(h.state.accountNotice).toBeNull();
  });

  it('actionReloadData keeps new-client health/markets and ignores delayed old-client responses', async () => {
    const dHealth = deferred<any>();
    const dMarkets = deferred<any>();
    const dRegistry = deferred<any>();
    const dHealthB = deferred<any>();
    const dMarketsB = deferred<any>();
    const dRegistryB = deferred<any>();
    const clientA = {
      mode: 'live' as const,
      baseUrl: 'https://a.example',
      getHealth: jest.fn(() => dHealth.promise),
      getMarkets: jest.fn(() => dMarkets.promise),
      fetchRegistryStatus: jest.fn(() => dRegistry.promise),
    };
    const clientB = {
      mode: 'live' as const,
      baseUrl: 'https://b.example',
      getHealth: jest.fn(() => dHealthB.promise),
      getMarkets: jest.fn(() => dMarketsB.promise),
      fetchRegistryStatus: jest.fn(() => dRegistryB.promise),
    };
    const h = makeSettingsCtx({ state: { client: clientA, health: null, marketsResp: null } });
    const taskA = actionReloadData(h.ctx);

    // Custom URL changed while client A was still in flight.
    h.state.client = clientB;
    const taskB = actionReloadData(h.ctx);
    const healthB = { status: 'ok', ready: true, epochId: '9' } as any;
    const marketsB = { epochId: '9', epochTs: 1, epochRootHex: 'bb'.repeat(32), markets: [] } as any;
    dHealthB.resolve(healthB);
    dMarketsB.resolve(marketsB);
    dRegistryB.resolve({ configured: true, registry: null });
    await taskB;
    expect(h.state.health).toEqual(healthB);
    expect(h.state.marketsResp).toEqual(marketsB);

    // Late client A response must not overwrite B's state.
    dHealth.resolve({ status: 'error', ready: false, epochId: '1' } as any);
    dMarkets.resolve({ epochId: '1', epochTs: 1, epochRootHex: 'aa'.repeat(32), markets: [] } as any);
    dRegistry.resolve({ configured: false, registry: null });
    await taskA;
    expect(h.state.health).toEqual(healthB);
    expect(h.state.marketsResp).toEqual(marketsB);
  });

  it('actionRefreshLivePrices discards stale snapshots on mode switch and custom URL client swap', async () => {
    const snapshot = {
      TON: { priceUsd: 5 },
      tsTON: { priceUsd: 5 },
      USDT: { priceUsd: 1 },
      tstonPerTon: 1,
      sourcesUsed: ['test'],
      fetchedAtSec: 123,
    } as any;
    const scenarios: Array<{
      label: string;
      mutate: (h: ReturnType<typeof makeSettingsCtx>, clientB: unknown) => void;
    }> = [
      {
        label: 'mode switch',
        mutate: (h) => {
          h.state.mode = 'testnet';
        },
      },
      {
        label: 'client swap',
        mutate: (h, clientB) => {
          h.state.client = clientB;
        },
      },
    ];
    for (const scenario of scenarios) {
      const pending = deferred<any>();
      const spy = jest
        .spyOn(livePricesModule, 'fetchLiveMarketPrices')
        .mockReturnValue(pending.promise);
      try {
        const clientA = { mode: 'live', baseUrl: 'https://a.example' };
        const clientB = { mode: 'live', baseUrl: 'https://b.example' };
        const h = makeSettingsCtx({
          state: { mode: 'mainnet', client: clientA, livePrices: null, busy: null },
        });
        const task = actionRefreshLivePrices(h.ctx);
        scenario.mutate(h, clientB);
        pending.resolve(snapshot);
        await task;
        expect({ label: scenario.label, livePrices: h.state.livePrices }).toEqual({
          label: scenario.label,
          livePrices: null,
        });
        expect(h.ctx.rerender).not.toHaveBeenCalled();
      } finally {
        spy.mockRestore();
      }
    }
  });

  it('isolates out-of-order market history loads and never rerenders a stale market', async () => {
    const pending = deferred<any>();
    const spy = jest
      .spyOn(
        require('../src/tma/src/app/onchainHistory'),
        'fetchTonApiMarketHistoryResult'
      )
      .mockReturnValue(pending.promise);
    try {
      const market0 = { ...DEMO_MARKETS[0]! } as MarketTelemetry;
      const market1 = { ...DEMO_MARKETS[1]! } as MarketTelemetry;
      const { ctx, state } = makeDemoTradeCtx({
        state: {
          mode: 'mainnet',
          route: 'trade',
          tradeBottomTab: 'history',
          selectedMarketId: 0,
          client: { mode: 'live', baseUrl: 'https://indexer.example' },
        },
        ctx: {
          resolveSelectedPoolAddress: (id: number) =>
            id === 0 ? POOL_ADDRESS : `0:${'d'.repeat(64)}`,
        },
      });
      ensureOnchainMarketHistory(ctx, market0, true);
      // User switches to market #1 while market #0 is still loading.
      state.selectedMarketId = 1;
      pending.resolve({
        entries: [sampleActivityEntry(1)],
        rawEventCount: 1,
        pagesFetched: 1,
      });
      await flushMicrotasks(20);
      expect(ctx.rerender).not.toHaveBeenCalled();
      expect(getOnchainMarketHistoryState(ctx, market1).status).toBe('loading');
      expect(getOnchainMarketHistoryState(ctx, market0).status).toBe('ready');
    } finally {
      spy.mockRestore();
    }
  });

  it('drops out-of-order history results after custom URL client swap', async () => {
    const pending = deferred<any>();
    const spy = jest
      .spyOn(
        require('../src/tma/src/app/onchainHistory'),
        'fetchTonApiMarketHistoryResult'
      )
      .mockReturnValue(pending.promise);
    try {
      const market = { ...DEMO_MARKETS[0]! } as MarketTelemetry;
      const { ctx, state } = makeDemoTradeCtx({
        state: {
          mode: 'mainnet',
          route: 'trade',
          tradeBottomTab: 'history',
          selectedMarketId: 0,
          client: { mode: 'live', baseUrl: 'https://indexer-a.example' },
        },
      });
      ensureOnchainMarketHistory(ctx, market, true);
      state.client = { mode: 'live', baseUrl: 'https://indexer-b.example' };
      pending.resolve({
        entries: [sampleActivityEntry(1)],
        rawEventCount: 1,
        pagesFetched: 1,
      });
      await flushMicrotasks(20);
      expect(ctx.rerender).not.toHaveBeenCalled();
      expect(getOnchainMarketHistoryState(ctx, market).status).toBe('loading');
    } finally {
      spy.mockRestore();
    }
  });

  it('keeps out-of-order price-history market requests isolated and invalidates in-flight cache on origin switch', async () => {
    const d0 = deferred<any>();
    const d1 = deferred<any>();
    const fetchImpl = ((input: unknown) => {
      const url = String(input);
      if (url.includes('/api/v1/ohlcv/0?')) return d0.promise;
      if (url.includes('/api/v1/ohlcv/1?')) return d1.promise;
      throw new Error(`unexpected URL ${url}`);
    }) as unknown as typeof fetch;

    const p0 = fetchLivePairPriceHistory(0, '7d', {
      indexerBaseUrl: 'https://idx-a.example',
      fetchImpl,
    });
    const p1 = fetchLivePairPriceHistory(1, '7d', {
      indexerBaseUrl: 'https://idx-a.example',
      fetchImpl,
    });
    d1.resolve({
      ok: true,
      status: 200,
      json: async () => ({ points: [{ timestampSec: 1_700_000_000, price: 20 }] }),
    });
    await expect(p1).resolves.toMatchObject({
      points: [{ timestampSec: 1_700_000_000, price: 20 }],
    });
    d0.resolve({
      ok: true,
      status: 200,
      json: async () => ({ points: [{ timestampSec: 1_700_000_000, price: 10 }] }),
    });
    await expect(p0).resolves.toMatchObject({
      points: [{ timestampSec: 1_700_000_000, price: 10 }],
    });

    // Cross-origin: a new origin must fetch its own data, not reuse idx-a's cache.
    const originB = jest.fn(async (_input: unknown) => ({
      ok: true,
      status: 200,
      json: async () => ({ points: [{ timestampSec: 1_700_000_000, price: 33 }] }),
    }));
    const b = await fetchLivePairPriceHistory(0, '7d', {
      indexerBaseUrl: 'https://idx-b.example',
      fetchImpl: originB as unknown as typeof fetch,
    });
    expect(b?.points[0]?.price).toBe(33);
    expect(String(originB.mock.calls[0]?.[0])).toContain('https://idx-b.example');
  });

  it('does not cache an in-flight history response resolved after cache clearing', async () => {
    const oldReq = deferred<any>();
    const fetchOld = ((input: unknown) => {
      expect(String(input)).toContain('https://idx-a.example');
      return oldReq.promise;
    }) as unknown as typeof fetch;
    const pendingOld = fetchLivePairPriceHistory(0, '7d', {
      indexerBaseUrl: 'https://idx-a.example',
      fetchImpl: fetchOld,
    });
    // Simulates actionApplyCustomUrl / selectMode cache reset mid-flight.
    clearLivePricesCache();
    oldReq.resolve({
      ok: true,
      status: 200,
      json: async () => ({ points: [{ timestampSec: 1_700_000_000, price: 7 }] }),
    });
    await expect(pendingOld).resolves.toMatchObject({
      points: [{ timestampSec: 1_700_000_000, price: 7 }],
    });
    const fetchNew = jest.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ points: [{ timestampSec: 1_700_000_100, price: 8 }] }),
    }));
    const fresh = await fetchLivePairPriceHistory(0, '7d', {
      indexerBaseUrl: 'https://idx-a.example',
      fetchImpl: fetchNew as unknown as typeof fetch,
    });
    expect(fetchNew).toHaveBeenCalledTimes(1);
    expect(fresh?.points[0]?.price).toBe(8);
  });

  it('actionApplyCustomUrl clears caches, preserves mainnet/testnet, and invalidates wallet-balance cache', async () => {
    const address = WALLET_ADDRESS;
    const fetchAccount = jest.fn(async () =>
      jsonResponse({
        network: 'testnet',
        ton: 1.5,
        usdt: 2,
        tston: 3,
        fetchedAtSec: Math.floor(Date.now() / 1000),
      })
    );
    const seeded = await fetchWalletTokenBalances(address, {
      network: 'testnet',
      indexerBaseUrl: 'https://indexer-a.example',
      fetchImpl: fetchAccount as unknown as typeof fetch,
    });
    expect(seeded?.source).toBe('indexer');

    const originalFetch = (globalThis as { fetch?: unknown }).fetch;
    (globalThis as { fetch?: unknown }).fetch = jest.fn(async () => {
      throw new Error('offline in test');
    });
    try {
      const h = makeSettingsCtx({
        state: {
          mode: 'testnet',
          devModeUnlocked: true,
          customUrl: 'https://indexer-b.example',
          walletBalances: seeded,
          livePrices: makeLivePricesSnapshot(),
          account: { old: true },
          built: { old: true },
        },
      });
      actionApplyCustomUrl(h.ctx);
      expect(h.state.mode).toBe('testnet');
      expect((h.state.client as { baseUrl: string }).baseUrl).toBe('https://indexer-b.example');
      expect(h.state.walletBalances).toBeNull();
      expect(h.state.livePrices).toBeNull();
      expect(h.state.account).toBeNull();
      expect(h.state.built).toBeNull();
      expect(h.state.swap.quoteGeneration).toBe(4);
      expect(h.state.swap.simulation).toBeNull();
      expect(h.state.swap.receipt).toBeNull();
      await flushMicrotasks(10);
    } finally {
      if (originalFetch === undefined) delete (globalThis as { fetch?: unknown }).fetch;
      else (globalThis as { fetch?: unknown }).fetch = originalFetch;
    }

    // Cache was cleared -> same origin must hit the network again.
    const fetchAgain = jest.fn(async () =>
      jsonResponse({
        network: 'testnet',
        ton: 9,
        usdt: 2,
        tston: 3,
        fetchedAtSec: Math.floor(Date.now() / 1000),
      })
    );
    const after = await fetchWalletTokenBalances(address, {
      network: 'testnet',
      indexerBaseUrl: 'https://indexer-a.example',
      fetchImpl: fetchAgain as unknown as typeof fetch,
    });
    expect(fetchAgain).toHaveBeenCalledTimes(1);
    expect(after?.ton).toBe(9);
  });

  it('selectMode resets sparkline history cache alongside all other caches and guards stale sparkline writes', () => {
    const selectModeSlice = sliceBetween(
      appMainSrc,
      'function selectMode(mode: UiMode): void',
      'function buildWalletPopover'
    );
    expect(selectModeSlice).toContain('resetRealPoolHistoryCache();');
    expect(selectModeSlice).toContain('resetSparklineHistoryCache();');
    expect(selectModeSlice).toContain('clearOnchainMarketHistoryCache();');
    expect(selectModeSlice).toContain('clearLivePricesCache();');
    expect(selectModeSlice).toContain('resetTradePriceHistoryCaches();');
    expect(selectModeSlice).toContain('resetSwapHistoryCache();');
    expect(selectModeSlice.indexOf('resetSparklineHistoryCache()')).toBeLessThan(
      selectModeSlice.indexOf('state.loading = true')
    );

    const applySlice = sliceBetween(
      appMainSrc,
      'function applyCustomUrl(): void',
      'let lastWalletSyncRaw'
    );
    expect(applySlice).toContain('resetSparklineHistoryCache();');

    const resetSlice = sliceBetween(
      appMainSrc,
      'function resetSparklineHistoryCache(): void',
      'function ensureMarketSparklineHistory'
    );
    expect(resetSlice).toContain('sparklineHistoryGeneration += 1;');
    expect(resetSlice).toContain('sparklineHistoryInFlight.clear();');
    expect(resetSlice).toContain('sparklineHistoryLastAttempt.clear();');
    expect(resetSlice).toContain('sparklineHistoryFetchedAt.clear();');

    const ensureSlice = sliceBetween(
      appMainSrc,
      'function ensureMarketSparklineHistory',
      'function mountDynamicWidgets'
    );
    expect(ensureSlice).toContain('const requestGeneration = sparklineHistoryGeneration;');
    expect(ensureSlice).toContain('state.mode !== requestMode');
    expect(ensureSlice).toContain('state.client !== requestClient');
    expect(ensureSlice).toContain('requestGeneration !== sparklineHistoryGeneration');
    expect(ensureSlice).toContain('state.mode === \'demo\'');
  });
});

// ===========================================================================
// 2. Tandem API & network failure chaos
// ===========================================================================
describe('Wave 4B chaos — indexer client network failures', () => {
  const baseUrl = 'https://indexer.example';

  it('rejects truncated JSON, non-JSON HTML and failed body reads as malformed_json', async () => {
    const bodies: Array<{ label: string; response: any }> = [
      { label: 'truncated JSON', response: apiResponse('{"status":"ok"') },
      { label: 'HTML 200', response: apiResponse('<html><body>gateway</body></html>') },
      {
        label: 'throwing text()',
        response: {
          ok: true,
          status: 200,
          text: async () => {
            throw new Error('socket reset');
          },
        },
      },
    ];
    for (const item of bodies) {
      const client = new AegisIndexerClient({
        baseUrl,
        fetchFn: (async () => item.response) as any,
      });
      await expect(client.getHealth()).rejects.toMatchObject({
        code: 'malformed_json',
      });
    }
  });

  it('surfaces HTTP 500/502/503/429 as http_error with status and no parsed apiError for HTML', async () => {
    for (const status of [500, 502, 503, 429]) {
      const client = new AegisIndexerClient({
        baseUrl,
        fetchFn: (async () => apiResponse('<html>error</html>', { status })) as any,
      });
      const err = await client.getMarkets().then(
        () => null,
        (e) => e
      );
      expect(err).toBeInstanceOf(IndexerApiError);
      expect(err.code).toBe('http_error');
      expect(err.status).toBe(status);
      expect(err.apiError).toBeUndefined();
    }
  });

  it('parses degraded health on 503 JSON but rejects 503 HTML/truncated and 429', async () => {
    const healthPayload = {
      status: 'degraded',
      ready: false,
      uptimeSec: 10,
      pqTlsRecommended: 'required',
      marketsCount: 3,
      epochId: '5',
      epochTs: 1_700_000_000,
      epochRootHex: 'aa'.repeat(32),
    };
    const degradedClient = new AegisIndexerClient({
      baseUrl,
      fetchFn: (async () => apiResponse(healthPayload, { status: 503 })) as any,
    });
    const health = await degradedClient.getHealth();
    expect(health.status).toBe('degraded');
    expect(health.ready).toBe(false);

    for (const body of ['<html>503</html>', '{"status":']) {
      const broken = new AegisIndexerClient({
        baseUrl,
        fetchFn: (async () => apiResponse(body, { status: 503 })) as any,
      });
      await expect(broken.getHealth()).rejects.toMatchObject({ code: 'malformed_json' });
    }
    const rateLimited = new AegisIndexerClient({
      baseUrl,
      fetchFn: (async () => apiResponse(healthPayload, { status: 429 })) as any,
    });
    await expect(rateLimited.getHealth()).rejects.toMatchObject({
      code: 'http_error',
      status: 429,
    });
  });

  it('enforces request and body-read timeout deadlines and clears timers', async () => {
    jest.useFakeTimers();
    const urls: string[] = [];
    const signals: Array<AbortSignal | undefined> = [];
    const client = new AegisIndexerClient({
      baseUrl,
      timeoutMs: 100,
      fetchFn: hangingAbortFetch(urls, signals) as any,
    });
    const pending = client.getMarkets().then(
      () => null,
      (err) => err
    );
    await jest.advanceTimersByTimeAsync(100);
    const err = await pending;
    expect(err).toBeInstanceOf(IndexerApiError);
    expect(err.code).toBe('timeout');
    expect(signals[0]?.aborted).toBe(true);
    expect(jest.getTimerCount()).toBe(0);

    const bodyTimeoutClient = new AegisIndexerClient({
      baseUrl,
      timeoutMs: 100,
      fetchFn: (async () => ({
        ok: true,
        status: 200,
        text: () => new Promise<string>(() => undefined),
      })) as any,
    });
    const bodyPending = bodyTimeoutClient.getHealth().then(
      () => null,
      (e) => e
    );
    await jest.advanceTimersByTimeAsync(100);
    const bodyErr = await bodyPending;
    expect(bodyErr).toBeInstanceOf(IndexerApiError);
    expect(bodyErr.code).toBe('timeout');
    expect(jest.getTimerCount()).toBe(0);
  });

  it('degrades optional positions endpoint only on 404/405/501 and throws 500/502/429', async () => {
    for (const status of [404, 405, 501]) {
      const client = new AegisIndexerClient({
        baseUrl,
        fetchFn: (async () => apiResponse({}, { status })) as any,
      });
      await expect(client.getMarketPositions(0)).resolves.toEqual({
        marketId: 0,
        positions: [],
        supported: false,
      });
    }
    for (const status of [500, 502, 429]) {
      const client = new AegisIndexerClient({
        baseUrl,
        fetchFn: (async () => apiResponse({}, { status })) as any,
      });
      await expect(client.getMarketPositions(0)).rejects.toMatchObject({
        code: 'http_error',
        status,
      });
    }
    const notFound = new AegisIndexerClient({
      baseUrl,
      fetchFn: (async () => apiResponse('{"error":"missing"}', { status: 404 })) as any,
    });
    await expect(notFound.getMarket(0)).rejects.toMatchObject({
      code: 'not_found',
      status: 404,
    });
  });
});

describe('Wave 4B chaos — PQ-state L1 corroboration fail-closed', () => {
  const PQ_OPTS = {
    network: 'mainnet' as OnchainNetwork,
    positionAddress: POSITION_ADDRESS,
    indexerBaseUrl: 'https://indexer.example',
  };

  function routedFetch(indexerBody: unknown, tonApiBody: unknown, calls?: string[]) {
    return (async (input: unknown) => {
      const url = String(input);
      calls?.push(url);
      if (url.includes('/api/v1/ton/pq-state/')) {
        return jsonResponse(indexerBody);
      }
      return jsonResponse(tonApiBody);
    }) as unknown as typeof fetch;
  }

  it('corroborates initialized indexer + L1 state and both-uninitialized state', async () => {
    const slots = [
      { nextLeaf: 3, bitmap: '0x0000000000000007' },
      { nextLeaf: 1, bitmap: '0x0000000000000001' },
      { nextLeaf: 0, bitmap: '0x0000000000000000' },
      { nextLeaf: 2, bitmap: '0x0000000000000003' },
    ];
    const res = await fetchOnchainPqState({
      ...PQ_OPTS,
      fetchImpl: routedFetch(
        indexerPqState({
          xmssRootHex: ROOT_HEX.toUpperCase(),
          slots: slots.map((s, slot) => ({
            slot,
            nextLeaf: s.nextLeaf,
            bitmap: s.bitmap.toUpperCase().replace('0X', '0x'),
          })),
        }),
        tonApiPqStateStackWithSlots(slots)
      ),
    });
    expect(res).toEqual({
      initialized: true,
      xmssRootHex: ROOT_HEX,
      xmssHeight: 12,
      networkId: -239,
      slots: slots.map((s, slot) => ({ slot, ...s })),
    });

    const uninitSlots = zeroSlots().map(({ nextLeaf, bitmap }) => ({ nextLeaf, bitmap }));
    const uninit = await fetchOnchainPqState({
      ...PQ_OPTS,
      fetchImpl: routedFetch(
        {
          network: 'mainnet',
          initialized: false,
          xmssRootHex: '0'.repeat(64),
          xmssHeight: 0,
          networkId: -239,
          slots: zeroSlots(),
        },
        tonApiPqStateStackWithSlots(uninitSlots, {
          rootHex: '0'.repeat(64),
          height: 0,
          networkId: -239,
        })
      ),
    });
    expect(uninit).toEqual({
      initialized: false,
      xmssRootHex: '0'.repeat(64),
      xmssHeight: 0,
      networkId: -239,
      slots: zeroSlots(),
    });
  });

  it('fails closed on initialized conflict, root/height mismatch, leaf inflation and bitmap inflation', async () => {
    const baseSlots = [
      { nextLeaf: 5, bitmap: '0x000000000000001f' },
      { nextLeaf: 0, bitmap: '0x0000000000000000' },
      { nextLeaf: 0, bitmap: '0x0000000000000000' },
      { nextLeaf: 0, bitmap: '0x0000000000000000' },
    ];
    const l1 = tonApiPqStateStackWithSlots(baseSlots);
    const cases: Array<{ label: string; indexer: unknown; tonApi: unknown }> = [
      {
        label: 'initialized flag conflict',
        indexer: {
          network: 'mainnet',
          initialized: false,
          xmssRootHex: '0'.repeat(64),
          xmssHeight: 0,
          networkId: -239,
          slots: zeroSlots(),
        },
        tonApi: l1,
      },
      {
        label: 'root mismatch',
        indexer: indexerPqState({ xmssRootHex: 'aa'.repeat(32), slots: zeroSlots() }),
        tonApi: l1,
      },
      {
        label: 'height mismatch',
        indexer: indexerPqState({ xmssHeight: 13, slots: zeroSlots() }),
        tonApi: l1,
      },
      {
        label: 'indexer leaf inflation',
        indexer: indexerPqState({
          slots: [
            { slot: 0, nextLeaf: 6, bitmap: '0x000000000000001f' },
            { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
            { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
            { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
          ],
        }),
        tonApi: l1,
      },
      {
        label: 'indexer bitmap inflation (delta 0)',
        indexer: indexerPqState({
          slots: [
            { slot: 0, nextLeaf: 5, bitmap: '0x000000000000003f' },
            { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
            { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
            { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
          ],
        }),
        tonApi: l1,
      },
      {
        label: 'indexer shifted bitmap inflation (delta 1)',
        indexer: indexerPqState({
          slots: [
            { slot: 0, nextLeaf: 4, bitmap: '0x000000000000003f' },
            { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
            { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
            { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
          ],
        }),
        tonApi: l1,
      },
      {
        label: 'L1 networkId wrong-chain rejection',
        indexer: indexerPqState({ slots: zeroSlots() }),
        tonApi: tonApiPqStateStackWithSlots(
          baseSlots.map((s) => ({ nextLeaf: 0, bitmap: '0x0000000000000000' })),
          { networkId: -3 }
        ),
      },
    ];
    for (const item of cases) {
      const result = await fetchOnchainPqState({
        ...PQ_OPTS,
        fetchImpl: routedFetch(item.indexer, item.tonApi),
      });
      expect({ label: item.label, result }).toEqual({ label: item.label, result: null });
    }
  });

  it('falls back silently to L1 when the indexer payload is corrupt/HTML/500/429/schema-invalid', async () => {
    const badIndexerResponses: Array<{ label: string; response: () => Promise<Response> }> = [
      { label: 'HTML 200', response: async () => textJsonHtml() },
      { label: 'truncated JSON', response: async () => brokenJsonResponse() },
      { label: 'HTTP 500', response: async () => jsonResponse({}, 500) },
      { label: 'HTTP 502 HTML', response: async () => textHtml502() },
      { label: 'HTTP 429', response: async () => jsonResponse({}, 429) },
      { label: 'network rejection', response: async () => { throw new Error('reset'); } },
      { label: 'network mismatch', response: async () => jsonResponse(indexerPqState({ network: 'testnet' })) },
      {
        label: 'truncated slots',
        response: async () =>
          jsonResponse(indexerPqState({ slots: [{ slot: 0, nextLeaf: 0, bitmap: '0x0000000000000000' }] })),
      },
    ];
    for (const item of badIndexerResponses) {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/ton/pq-state/')) return item.response();
        return jsonResponse(tonApiPqStateStackWithSlots(zeroSlots()));
      }) as unknown as typeof fetch;
      const result = await fetchOnchainPqState({ ...PQ_OPTS, fetchImpl });
      expect({ label: item.label, result: result?.initialized }).toEqual({
        label: item.label,
        result: true,
      });
      expect(calls).toEqual([
        onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
        onchainPqStateUrl('mainnet', POSITION_ADDRESS),
      ]);
    }
  });

  it('fails closed when L1 is unavailable/conflicting even with a valid indexer response', async () => {
    const l1Failures: Array<{ label: string; response: () => Promise<Response> }> = [
      { label: 'HTTP 503', response: async () => jsonResponse({}, 503) },
      { label: 'HTTP 500 HTML', response: async () => textHtml502() },
      { label: 'truncated JSON', response: async () => brokenJsonResponse() },
      { label: 'network rejection', response: async () => { throw new Error('down'); } },
      { label: 'exit_code != 0', response: async () => jsonResponse({ success: false, exit_code: 13 }) },
      {
        label: 'slotless L1 initialized response? no: malformed stack',
        response: async () => jsonResponse({ success: true, exit_code: 0, stack: [] }),
      },
    ];
    for (const item of l1Failures) {
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        if (url.includes('/api/v1/ton/pq-state/')) {
          return jsonResponse(indexerPqState({ slots: zeroSlots() }));
        }
        return item.response();
      }) as unknown as typeof fetch;
      const result = await fetchOnchainPqState({ ...PQ_OPTS, fetchImpl });
      expect({ label: item.label, result }).toEqual({ label: item.label, result: null });
    }
  });

  it('shares one absolute deadline across indexer and L1, aborting both and leaving no timers', async () => {
    jest.useFakeTimers();
    const urls: string[] = [];
    const signals: Array<AbortSignal | undefined> = [];
    const pending = fetchOnchainPqState({
      ...PQ_OPTS,
      timeoutMs: 100,
      fetchImpl: hangingAbortFetch(urls, signals),
    });
    await jest.advanceTimersByTimeAsync(100);
    await expect(pending).resolves.toBeNull();
    expect(urls).toEqual([
      onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
      onchainPqStateUrl('mainnet', POSITION_ADDRESS),
    ]);
    expect(signals.every((signal) => signal?.aborted === true)).toBe(true);
    expect(jest.getTimerCount()).toBe(0);
  });

  it('still returns corroborated L1 state when only the indexer hangs until the deadline', async () => {
    jest.useFakeTimers();
    const urls: string[] = [];
    const signals: Array<AbortSignal | undefined> = [];
    const fetchImpl = ((input: unknown, init?: { signal?: AbortSignal }) => {
      const url = String(input);
      urls.push(url);
      if (url.includes('/api/v1/ton/pq-state/')) {
        const signal = init?.signal;
        signals.push(signal);
        return new Promise((_, reject) => {
          if (signal?.aborted) reject(new Error('aborted'));
          else signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
        });
      }
      return Promise.resolve(jsonResponse(tonApiPqStateStackWithSlots(zeroSlots())));
    }) as unknown as typeof fetch;
    const pending = fetchOnchainPqState({ ...PQ_OPTS, timeoutMs: 100, fetchImpl });
    await jest.advanceTimersByTimeAsync(100);
    const result = await pending;
    expect(result?.initialized).toBe(true);
    expect(signals[0]?.aborted).toBe(true);
    expect(jest.getTimerCount()).toBe(0);
  });
});

describe('Wave 4B chaos — market activity empty-capped fallthrough and fallback', () => {
  const HISTORY_OPTS = {
    network: 'mainnet' as OnchainNetwork,
    poolAddress: POOL_ADDRESS,
    market: MARKET_META,
    marketId: 0,
    limit: 12,
    indexerBaseUrl: 'https://indexer.example',
  };

  it('falls through empty-capped indexer activity to TonAPI, but trusts true zero-event indexer result', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.includes('/api/v1/markets/')) {
        return jsonResponse({
          network: 'mainnet',
          entries: [],
          rawEventCount: 50,
          pagesFetched: 1,
        });
      }
      return jsonResponse(tonApiSupplyEvents());
    }) as unknown as typeof fetch;

    const res = await fetchTonApiMarketHistoryResult({ ...HISTORY_OPTS, fetchImpl });
    expect(res?.entries).toHaveLength(1);
    expect(res?.entries[0]?.actionLabel).toBe('Supply');
    expect(calls).toEqual([
      onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12),
      onchainMarketEventsUrl('mainnet', POOL_ADDRESS, 50),
    ]);

    const zeroCalls: string[] = [];
    const zeroFetch = (async (input: unknown) => {
      zeroCalls.push(String(input));
      return jsonResponse({
        network: 'mainnet',
        entries: [],
        rawEventCount: 0,
        pagesFetched: 2,
      });
    }) as unknown as typeof fetch;
    const zero = await fetchTonApiMarketHistoryResult({ ...HISTORY_OPTS, fetchImpl: zeroFetch });
    expect(zero).toEqual({ entries: [], rawEventCount: 0, pagesFetched: 2 });
    expect(zeroCalls).toEqual([onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12)]);
  });

  it('falls back to TonAPI on indexer HTML/truncated/500/502/503/429/network errors', async () => {
    const failures: Array<{ label: string; response: () => Promise<Response> }> = [
      { label: 'HTML 502', response: async () => textHtml502() },
      { label: 'HTML 200', response: async () => textJsonHtml() },
      { label: 'truncated JSON', response: async () => brokenJsonResponse() },
      { label: 'HTTP 500', response: async () => jsonResponse({}, 500) },
      { label: 'HTTP 503', response: async () => jsonResponse({}, 503) },
      { label: 'HTTP 429', response: async () => jsonResponse({}, 429) },
      { label: 'network rejection', response: async () => { throw new Error('reset'); } },
      {
        label: 'invalid entry direction',
        response: async () =>
          jsonResponse({
            network: 'mainnet',
            entries: [{ ...sampleActivityEntry(1), direction: 'sideways' }],
            rawEventCount: 1,
            pagesFetched: 1,
          }),
      },
    ];
    for (const item of failures) {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/markets/')) return item.response();
        return jsonResponse(tonApiSupplyEvents());
      }) as unknown as typeof fetch;
      const res = await fetchTonApiMarketHistoryResult({ ...HISTORY_OPTS, fetchImpl });
      expect({ label: item.label, entries: res?.entries.length ?? -1 }).toEqual({
        label: item.label,
        entries: 1,
      });
      expect(calls[0]).toBe(onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12));
      expect(calls[1]).toBe(onchainMarketEventsUrl('mainnet', POOL_ADDRESS, 50));
    }
  });

  it('returns partial TonAPI history on a mid-pagination error and null when first page fails', async () => {
    let page = 0;
    const partialFetch = (async (input: unknown) => {
      const url = String(input);
      if (url.includes('/api/v1/markets/')) {
        return jsonResponse({}, 502);
      }
      page += 1;
      if (page === 1) return jsonResponse(tonApiSupplyEvents('42'));
      return jsonResponse({}, 500);
    }) as unknown as typeof fetch;
    const partial = await fetchTonApiMarketHistoryResult({ ...HISTORY_OPTS, fetchImpl: partialFetch });
    expect(partial?.entries).toHaveLength(1);
    expect(page).toBe(2);

    const firstPageFail = (async (input: unknown) => {
      if (String(input).includes('/api/v1/markets/')) return jsonResponse({}, 502);
      return brokenJsonResponse();
    }) as unknown as typeof fetch;
    await expect(
      fetchTonApiMarketHistoryResult({ ...HISTORY_OPTS, fetchImpl: firstPageFail })
    ).resolves.toBeNull();
  });

  it('honours one shared deadline: hanging indexer skips TonAPI; hanging TonAPI returns null with zero timers', async () => {
    jest.useFakeTimers();
    const urls: string[] = [];
    const signals: Array<AbortSignal | undefined> = [];
    const pendingIndexer = fetchTonApiMarketHistoryResult({
      ...HISTORY_OPTS,
      timeoutMs: 100,
      fetchImpl: hangingAbortFetch(urls, signals),
    });
    await jest.advanceTimersByTimeAsync(100);
    await expect(pendingIndexer).resolves.toBeNull();
    expect(urls).toEqual([onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12)]);
    expect(signals[0]?.aborted).toBe(true);
    expect(jest.getTimerCount()).toBe(0);

    const urls2: string[] = [];
    const signals2: Array<AbortSignal | undefined> = [];
    const fetchImpl = ((input: unknown, init?: { signal?: AbortSignal }) => {
      const url = String(input);
      urls2.push(url);
      if (url.includes('/api/v1/markets/')) {
        return Promise.resolve(jsonResponse({}, 502));
      }
      const signal = init?.signal;
      signals2.push(signal);
      return new Promise((_, reject) => {
        if (signal?.aborted) reject(new Error('aborted'));
        else signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      });
    }) as unknown as typeof fetch;
    const pendingTonApi = fetchTonApiMarketHistoryResult({
      ...HISTORY_OPTS,
      timeoutMs: 100,
      fetchImpl,
    });
    await jest.advanceTimersByTimeAsync(100);
    await expect(pendingTonApi).resolves.toBeNull();
    expect(urls2[0]).toBe(onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12));
    expect(urls2[1]).toBe(onchainMarketEventsUrl('mainnet', POOL_ADDRESS, 50));
    expect(signals2[0]?.aborted).toBe(true);
    expect(jest.getTimerCount()).toBe(0);
  });
});

describe('Wave 4B chaos — wallet balances indexer->TonAPI fallback', () => {
  const WALLET = WALLET_ADDRESS;
  const indexerPayload = (ton = 1.25) => ({
    network: 'mainnet',
    ton,
    usdt: 2.5,
    tston: 3.5,
    ston: 0.5,
    fetchedAtSec: Math.floor(Date.now() / 1000),
  });

  function makeWalletFetch(
    indexerHandler: () => Promise<Response>,
    calls: string[],
    opts: { jettonsHandler?: () => Promise<Response>; accountHandler?: () => Promise<Response> } = {}
  ): typeof fetch {
    return (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.includes('/api/v1/wallet/')) return indexerHandler();
      if (url.endsWith('/jettons')) {
        if (opts.jettonsHandler) return opts.jettonsHandler();
        return jsonResponse({
          balances: [
            { jetton: { address: USDT_RAW, decimals: 6 }, balance: '3000000' },
            { jetton: { address: TSTON_RAW, decimals: 9 }, balance: '4000000000' },
          ],
        });
      }
      if (url.includes('/v2/accounts/')) {
        if (opts.accountHandler) return opts.accountHandler();
        return jsonResponse({ balance: '2000000000' });
      }
      throw new Error(`unexpected URL ${url}`);
    }) as unknown as typeof fetch;
  }

  it('uses valid indexer balances without calling TonAPI', async () => {
    const calls: string[] = [];
    const fetchImpl = makeWalletFetch(
      async () => jsonResponse(indexerPayload()),
      calls
    );
    const res = await fetchWalletTokenBalances(WALLET, {
      network: 'mainnet',
      indexerBaseUrl: 'https://indexer.example/',
      fetchImpl,
    });
    expect(res).toMatchObject({
      address: WALLET,
      ton: 1.25,
      usdt: 2.5,
      tston: 3.5,
      ston: 0.5,
      source: 'indexer',
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toContain('https://indexer.example/api/v1/wallet/');
    expect(calls[0]).toContain('/balances');
  });

  it('falls back to TonAPI on indexer HTTP/HTML/truncated/schema corruption', async () => {
    const failures: Array<{ label: string; handler: () => Promise<Response> }> = [
      { label: 'HTTP 500', handler: async () => jsonResponse({}, 500) },
      { label: 'HTTP 502', handler: async () => jsonResponse({}, 502) },
      { label: 'HTTP 503', handler: async () => jsonResponse({}, 503) },
      { label: 'HTTP 429', handler: async () => jsonResponse({}, 429) },
      { label: 'HTML 200', handler: async () => textJsonHtml() },
      { label: 'truncated JSON', handler: async () => brokenJsonResponse() },
      {
        label: 'network mismatch',
        handler: async () => jsonResponse({ ...indexerPayload(), network: 'testnet' }),
      },
      {
        label: 'negative balance',
        handler: async () => jsonResponse({ ...indexerPayload(), ton: -1 }),
      },
      {
        label: 'bad fetchedAtSec',
        handler: async () => jsonResponse({ ...indexerPayload(), fetchedAtSec: 0 }),
      },
    ];
    for (const item of failures) {
      clearLivePricesCache();
      const calls: string[] = [];
      const res = await fetchWalletTokenBalances(WALLET, {
        network: 'mainnet',
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl: makeWalletFetch(item.handler, calls),
      });
      expect({ label: item.label, source: res?.source, ton: res?.ton, usdt: res?.usdt, tston: res?.tston }).toEqual({
        label: item.label,
        source: 'tonapi',
        ton: 2,
        usdt: 3,
        tston: 4,
      });
      expect(calls[0]).toContain('/api/v1/wallet/');
      expect(calls.some((u) => u.endsWith('/jettons'))).toBe(true);
    }
  });

  it('marks jettonsUnavailable when TonAPI jettons fail, and fails closed when account fails', async () => {
    clearLivePricesCache();
    const calls: string[] = [];
    const jettonsDown = await fetchWalletTokenBalances(WALLET, {
      indexerBaseUrl: 'https://indexer.example',
      fetchImpl: makeWalletFetch(async () => jsonResponse({}, 502), calls, {
        jettonsHandler: async () => brokenJsonResponse(),
      }),
    });
    expect(jettonsDown).toMatchObject({
      source: 'tonapi',
      ton: 2,
      usdt: 0,
      tston: 0,
      jettonsUnavailable: true,
    });

    clearLivePricesCache();
    for (const accountFail of [
      async () => jsonResponse({}, 503),
      async () => brokenJsonResponse(),
      async () => jsonResponse({ balance: 'not-a-number' }),
    ]) {
      const calls2: string[] = [];
      const res = await fetchWalletTokenBalances(WALLET, {
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl: makeWalletFetch(async () => textJsonHtml(), calls2, {
          accountHandler: accountFail,
        }),
      });
      expect(res).toBeNull();
    }
  });

  it('exhausting the shared deadline on a hanging indexer skips TonAPI and leaves no timers', async () => {
    jest.useFakeTimers();
    const urls: string[] = [];
    const signals: Array<AbortSignal | undefined> = [];
    const pending = fetchWalletTokenBalances(WALLET, {
      network: 'mainnet',
      indexerBaseUrl: 'https://indexer.example',
      timeoutMs: 100,
      fetchImpl: hangingAbortFetch(urls, signals),
    });
    await jest.advanceTimersByTimeAsync(100);
    await expect(pending).resolves.toBeNull();
    expect(urls).toHaveLength(1);
    expect(urls[0]).toContain('https://indexer.example/api/v1/wallet/');
    expect(signals[0]?.aborted).toBe(true);
    expect(jest.getTimerCount()).toBe(0);
  });

  it('clearLivePricesCache prevents a stale in-flight response from poisoning the cache', async () => {
    const address = `0:${'e1'.repeat(32)}`;
    const oldReq = deferred<Response>();
    const oldFetch = ((input: unknown) => {
      expect(String(input)).toContain('https://indexer.example/api/v1/wallet/');
      return oldReq.promise;
    }) as unknown as typeof fetch;
    const pendingOld = fetchWalletTokenBalances(address, {
      network: 'mainnet',
      indexerBaseUrl: 'https://indexer.example',
      fetchImpl: oldFetch,
    });
    clearLivePricesCache();
    oldReq.resolve(jsonResponse(indexerPayload(1)));
    const oldRes = await pendingOld;
    expect(oldRes?.ton).toBe(1);

    const freshFetch = jest.fn(async () => jsonResponse(indexerPayload(9)));
    const freshRes = await fetchWalletTokenBalances(address, {
      network: 'mainnet',
      indexerBaseUrl: 'https://indexer.example',
      fetchImpl: freshFetch as unknown as typeof fetch,
    });
    expect(freshFetch).toHaveBeenCalledTimes(1);
    expect(freshRes?.ton).toBe(9);
  });

  it('isolates wallet-balance caches per indexer origin and validates addresses', async () => {
    const address = `0:${'e2'.repeat(32)}`;
    const fetchImpl = jest.fn(async (input: unknown) => {
      const url = String(input);
      const ton = url.startsWith('https://origin-a.example') ? 1 : 2;
      return jsonResponse(indexerPayload(ton));
    });
    const a1 = await fetchWalletTokenBalances(address, {
      network: 'mainnet',
      indexerBaseUrl: 'https://origin-a.example',
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    const b1 = await fetchWalletTokenBalances(address, {
      network: 'mainnet',
      indexerBaseUrl: 'https://origin-b.example',
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    const a2 = await fetchWalletTokenBalances(address, {
      network: 'mainnet',
      indexerBaseUrl: 'https://origin-a.example/',
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(a1?.ton).toBe(1);
    expect(b1?.ton).toBe(2);
    expect(a2?.ton).toBe(1);
    expect(fetchImpl).toHaveBeenCalledTimes(2);

    clearLivePricesCache();
    const invalid = jest.fn();
    const bad = await fetchWalletTokenBalances('bad address with spaces', {
      fetchImpl: invalid as unknown as typeof fetch,
    });
    expect(bad).toBeNull();
    expect(invalid).not.toHaveBeenCalled();
  });
});

// ===========================================================================
// 3. Oracle dual-proof chaos
// ===========================================================================
describe('Wave 4B chaos — oracle dual-proof validation', () => {
  const NOW = 1_800_000_000;
  const market = { ...DEMO_MARKETS[0]!, tMaxLiq: 120 } as MarketTelemetry;

  function makeOracleCtx(epochTs: number | null = NOW - 10) {
    return {
      state: {
        mode: 'testnet',
        health: {
          epochId: '1',
          epochRootHex: 'aa'.repeat(32),
          epochTs,
        },
      },
      tr: (_ru: string, en: string) => en,
    } as unknown as TradeViewContext;
  }

  it('parses valid proofs with distinct col/loan sampleTs and multi-chunk paths', () => {
    const distinct = makeDualProof(
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: WAD / 100n, sampleTs: NOW - 5 },
      { feedId: 1, priceWad: WAD, sigmaWad: WAD / 1000n, sampleTs: NOW - 2 }
    );
    const raw = {
      marketId: 0,
      epochId: '1',
      epochRootHex: 'aa'.repeat(32),
      colFeedId: 0,
      loanFeedId: 1,
      colPriceWad: (5n * WAD).toString(),
      loanPriceWad: WAD.toString(),
      sampleTs: NOW - 2,
      dualProofBocBase64: distinct.toBoc().toString('base64'),
    };
    const parsed = (require('../src/tma/src/apiClient') as typeof import('../src/tma/src/apiClient')).parseOracleDualProofResponse(0, raw);
    expect(parsed.sampleTs).toBe(NOW - 2);
    expect(parsed.dualProofCell.refs).toHaveLength(2);

    const withPaths = beginCell()
      .storeRef(makeProofCell(0, 5n * WAD, WAD / 100n, NOW - 2, 4))
      .storeRef(makeProofCell(1, WAD, WAD / 1000n, NOW - 2, 2))
      .endCell();
    const parsedPaths = (require('../src/tma/src/apiClient') as typeof import('../src/tma/src/apiClient')).parseOracleDualProofResponse(0, {
      ...raw,
      sampleTs: NOW - 2,
      dualProofBocBase64: withPaths.toBoc().toString('base64'),
    });
    expect(parsedPaths.dualProofCell.refs).toHaveLength(2);
  });

  it('rejects malformed BOC refs, wrong feed IDs, mismatched metadata and non-positive prices', () => {
    const api = require('../src/tma/src/apiClient') as typeof import('../src/tma/src/apiClient');
    const base = makeOracleProof({ colSampleTs: NOW - 2, loanSampleTs: NOW - 2 });
    const baseRaw = {
      marketId: 0,
      epochId: '1',
      epochRootHex: base.epochRootHex,
      colFeedId: 0,
      loanFeedId: 1,
      colPriceWad: base.colPriceWad,
      loanPriceWad: base.loanPriceWad,
      sampleTs: base.sampleTs,
      dualProofBocBase64: base.dualProofBocBase64,
    };
    const oneRef = beginCell()
      .storeRef(makeProofCell(0, 5n * WAD, WAD / 100n, NOW - 2))
      .endCell();
    const badCases: Array<{ label: string; raw: Record<string, unknown> }> = [
      { label: 'missing base64', raw: { ...baseRaw, dualProofBocBase64: undefined } },
      { label: 'invalid base64 chars', raw: { ...baseRaw, dualProofBocBase64: '!!!!' } },
      { label: 'invalid BOC bytes', raw: { ...baseRaw, dualProofBocBase64: 'AAAA' } },
      {
        label: 'single ref dual cell',
        raw: { ...baseRaw, dualProofBocBase64: oneRef.toBoc().toString('base64') },
      },
      {
        label: 'trailing bits/garbage cell',
        raw: {
          ...baseRaw,
          dualProofBocBase64: beginCell().storeUint(1, 8).endCell().toBoc().toString('base64'),
        },
      },
      { label: 'wrong top col feed', raw: { ...baseRaw, colFeedId: 2 } },
      { label: 'wrong marketId', raw: { ...baseRaw, marketId: 1 } },
      {
        label: 'price mismatch',
        raw: { ...baseRaw, colPriceWad: (4n * WAD).toString() },
      },
      {
        label: 'sampleTs mismatch',
        raw: { ...baseRaw, sampleTs: NOW - 10 },
      },
      {
        label: 'zero price in cell',
        raw: {
          ...baseRaw,
          colPriceWad: '0',
          dualProofBocBase64: makeDualProof(
            { feedId: 0, priceWad: 0n, sigmaWad: WAD / 100n, sampleTs: NOW - 2 },
            { feedId: 1, priceWad: WAD, sigmaWad: WAD / 1000n, sampleTs: NOW - 2 }
          )
            .toBoc()
            .toString('base64'),
        },
      },
    ];
    for (const item of badCases) {
      expect(() => api.parseOracleDualProofResponse(0, item.raw as any)).toThrow(
        IndexerApiError
      );
      expect(() => api.parseOracleDualProofResponse(0, item.raw as any)).toThrow(
        /Invalid oracle proof response|malformed|structure|BOC|feed|marketId|price|sampleTs|dualProof/i
      );
    }
  });

  it('uses max(epochAge, sampleAge) for conservative relative-sigma band parity on both legs', () => {
    // epochTs = NOW-55; sampleTs = epochTs+5 = NOW-50 (the max allowed epoch skew).
    // Old sample-only age 50 keeps these sigmas <= deltaMax(0.02); the on-chain
    // conservative band age (55) must reject them.
    const ctx = makeOracleCtx(NOW - 55);
    const colHigh = makeOracleProof({
      colSampleTs: NOW - 50,
      loanSampleTs: NOW - 50,
      colSigmaWad: 98_700_000_000_000_000n,
    });
    expect(
      validateOracleProofFreshness(ctx, market, colHigh, 'borrow', false, NOW)
    ).toMatch(/spread|bound|спред/i);

    const loanHigh = makeOracleProof({
      colSampleTs: NOW - 50,
      loanSampleTs: NOW - 50,
      colSigmaWad: WAD / 100n,
      loanSigmaWad: 19_740_000_000_000_000n,
    });
    expect(
      validateOracleProofFreshness(ctx, market, loanHigh, 'borrow', false, NOW)
    ).toMatch(/spread|bound|спред/i);

    // Small sigma still passes at the combined age 55.
    const small = makeOracleProof({
      colSampleTs: NOW - 50,
      loanSampleTs: NOW - 50,
      colSigmaWad: WAD / 100n,
      loanSigmaWad: WAD / 1000n,
    });
    expect(validateOracleProofFreshness(ctx, market, small, 'borrow', false, NOW)).toBeNull();
  });

  it('enforces combined-age staleness boundary and rejects future sampleTs skew', () => {
    const lowSigma = {
      colSigmaWad: WAD / 100n,
      loanSigmaWad: WAD / 1000n,
    };
    // max(epochAge=60, sampleAge=55) == 60 -> allowed boundary.
    const atBoundary = makeOracleProof({
      colSampleTs: NOW - 55,
      loanSampleTs: NOW - 55,
      ...lowSigma,
    });
    expect(
      validateOracleProofFreshness(makeOracleCtx(NOW - 60), market, atBoundary, 'borrow', false, NOW)
    ).toBeNull();

    // max(epochAge=61, sampleAge=56) == 61 -> stale.
    const staleByEpoch = makeOracleProof({
      colSampleTs: NOW - 56,
      loanSampleTs: NOW - 56,
      ...lowSigma,
    });
    expect(
      validateOracleProofFreshness(makeOracleCtx(NOW - 61), market, staleByEpoch, 'borrow', false, NOW)
    ).toMatch(/stale|устаре/i);

    // Future skew: > now+30 rejected; > epochTs+5 rejected even if <= now+30.
    const futureNow = makeOracleProof({
      colSampleTs: NOW + 31,
      loanSampleTs: NOW + 31,
      ...lowSigma,
    });
    expect(
      validateOracleProofFreshness(makeOracleCtx(null), market, futureNow, 'borrow', false, NOW)
    ).toMatch(/future|будущ/i);

    const futureEpochSkew = makeOracleProof({
      colSampleTs: NOW - 4,
      loanSampleTs: NOW - 4,
      ...lowSigma,
    });
    expect(
      validateOracleProofFreshness(
        makeOracleCtx(NOW - 10),
        market,
        futureEpochSkew,
        'borrow',
        false,
        NOW
      )
    ).toMatch(/future|будущ/i);

    // Exactly now+30 with no epoch timestamp is allowed by the future check.
    const boundaryFuture = makeOracleProof({
      colSampleTs: NOW + 30,
      loanSampleTs: NOW + 30,
      ...lowSigma,
    });
    expect(
      validateOracleProofFreshness(makeOracleCtx(null), market, boundaryFuture, 'borrow', false, NOW)
    ).toBeNull();

    // Distinct leg sampleTs: max must equal proof.sampleTs, and both legs <= cutoffs.
    const distinct = makeOracleProof({
      colSampleTs: NOW - 3,
      loanSampleTs: NOW - 1,
      ...lowSigma,
    });
    expect(
      validateOracleProofFreshness(makeOracleCtx(NOW - 2), market, distinct, 'borrow', false, NOW)
    ).toBeNull();
    const mismatch = { ...distinct, sampleTs: NOW - 3 };
    expect(
      validateOracleProofFreshness(makeOracleCtx(NOW - 2), market, mismatch, 'borrow', false, NOW)
    ).toMatch(/match|совпад|metadata/i);
  });

  it('rejects wrong feed IDs, malformed/missing cells and oversized spread before signing', () => {
    const ctx = makeOracleCtx(NOW - 1);
    const lowSigma = { colSigmaWad: WAD / 100n, loanSigmaWad: WAD / 1000n };
    const valid = makeOracleProof({ colSampleTs: NOW - 2, loanSampleTs: NOW - 2, ...lowSigma });
    expect(validateOracleProofFreshness(ctx, market, valid, 'borrow', false, NOW)).toBeNull();

    const wrongTopFeed = { ...valid, colFeedId: 9 };
    expect(
      validateOracleProofFreshness(ctx, market, wrongTopFeed, 'borrow', false, NOW)
    ).toMatch(/feed/i);

    const wrongCellFeed = makeOracleProof({
      colSampleTs: NOW - 2,
      loanSampleTs: NOW - 2,
      ...lowSigma,
      dualProofCell: makeDualProof(
        { feedId: 9, priceWad: 5n * WAD, sigmaWad: WAD / 100n, sampleTs: NOW - 2 },
        { feedId: 1, priceWad: WAD, sigmaWad: WAD / 1000n, sampleTs: NOW - 2 }
      ),
    });
    expect(
      validateOracleProofFreshness(ctx, market, wrongCellFeed, 'borrow', false, NOW)
    ).toMatch(/feed/i);

    const malformedCases: Array<{ label: string; proof: OracleDualProof }> = [
      {
        label: 'null cell',
        proof: { ...valid, dualProofCell: null as unknown as Cell },
      },
      {
        label: 'plain object cell',
        proof: { ...valid, dualProofCell: {} as unknown as Cell },
      },
      {
        label: 'one ref cell',
        proof: {
          ...valid,
          dualProofCell: beginCell()
            .storeRef(makeProofCell(0, 5n * WAD, WAD / 100n, NOW - 2))
            .endCell(),
        },
      },
      {
        label: 'trailing-bit cell',
        proof: {
          ...valid,
          dualProofCell: beginCell().storeUint(1, 8).endCell(),
        },
      },
    ];
    for (const item of malformedCases) {
      expect({
        label: item.label,
        error: validateOracleProofFreshness(ctx, market, item.proof, 'borrow', false, NOW),
      }).toEqual({
        label: item.label,
        error: expect.stringMatching(/invalid|structure|proof/i),
      });
    }

    const oversized = makeOracleProof({
      colSampleTs: NOW - 2,
      loanSampleTs: NOW - 2,
      colSigmaWad: WAD / 2n,
    });
    expect(
      validateOracleProofFreshness(ctx, market, oversized, 'borrow', false, NOW)
    ).toMatch(/spread|bound|спред/i);
  });

  it('prepareBuildParams rejects a malformed/wrong-feed oracle proof before producing params', async () => {
    const badProof = { ...makeOracleProof({ colSampleTs: NOW - 2, loanSampleTs: NOW - 2 }), colFeedId: 9 };
    const ctx: any = {
      state: {
        mode: 'testnet',
        action: 'borrow',
        amountInput: '1',
        guardInput: '0',
        recipientInput: '',
        exitIsCol: true,
        claimIsCol: false,
        userPositionAddressInput: `0:${'63'.repeat(32)}`,
        health: { epochId: '1', epochRootHex: 'aa'.repeat(32), epochTs: NOW - 10 },
      },
      tr: (_ru: string, en: string) => en,
      ownerRaw: () => ownerRaw,
      fetchOracleDualProof: async () => badProof,
      resolveActivePositionRecord: () => makePositionRecord(),
      resolveSelectedPoolAddress: () => POOL_ADDRESS,
    };
    const prepared = await prepareBuildParams(ctx, {
      market,
      opId: 1n,
      leafIdx: 0,
      validUntil: NOW + 600,
      preview: true,
    });
    expect(prepared.params).toBeUndefined();
    expect(prepared.error).toMatch(/feed/i);
  });

  it('validateOracleProofFreshness is a no-op for actions that do not require proofs and demo mode', () => {
    const ctx = makeOracleCtx(null);
    const proof = makeOracleProof({ colSampleTs: NOW + 100, loanSampleTs: NOW + 100 });
    expect(validateOracleProofFreshness(ctx, market, proof, 'supply', false, NOW)).toBeNull();
    const demoCtx = {
      state: { mode: 'demo', health: null },
      tr: (_r: string, en: string) => en,
    } as unknown as TradeViewContext;
    expect(validateOracleProofFreshness(demoCtx, market, proof, 'borrow', false, NOW)).toBeNull();
  });

  it('demo dual-proof builder output validates cleanly against demo health', () => {
    const proof = buildDemoOracleDualProof(0);
    expect(proof.dualProofCell.refs).toHaveLength(2);
    const demoHealth = (require('../src/tma/src/apiClient') as typeof import('../src/tma/src/apiClient')).DEMO_HEALTH;
    const ctx = {
      state: {
        mode: 'demo',
        health: { epochId: demoHealth.epochId, epochRootHex: demoHealth.epochRootHex, epochTs: demoHealth.epochTs },
      },
      tr: (_r: string, en: string) => en,
    } as unknown as TradeViewContext;
    expect(validateOracleProofFreshness(ctx, market, proof, 'borrow', false, demoHealth.epochTs)).toBeNull();
  });
});

// ===========================================================================
// 4. PQ vault & transaction chaos
// ===========================================================================
describe('Wave 4B chaos — PQ vault contention and transaction state machine', () => {
  it('serializes concurrent vault signers via Web Locks, rejects the stale tab and never reuses a leaf', async () => {
    const lock = installSerialLocks();
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage);
    const ks = await makeKeystore(0x51);
    vault.saveKeystore(ks);
    const snapA = vault.loadKeystore()!;
    const snapB = vault.loadKeystore()!;
    const message = {
      workchain: 0,
      contractAddr: new Uint8Array(32).fill(0x44),
      networkId: -239,
      validUntil: NOW_VALID_UNTIL,
      payloadHash: new Uint8Array(32).fill(0x55),
    };
    const results = await Promise.allSettled([
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: snapA,
        passphrase: PASS,
        slot: 0,
        message,
        wasm: fakeWasm(),
      }),
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: snapB,
        passphrase: PASS,
        slot: 0,
        message,
        wasm: fakeWasm(),
      }),
    ]);
    expect(lock.calls).toEqual([AEGIS_KEYSTORE_LOCK_NAME, AEGIS_KEYSTORE_LOCK_NAME]);
    const fulfilled = results.filter(
      (r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof signWithAegisPqKeystoreFromVault>>> =>
        r.status === 'fulfilled'
    );
    const rejected = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(fulfilled[0]!.value.reservation.leafIdx).toBe(0);
    expect(rejected[0]!.reason).toBeInstanceOf(StaleKeystoreError);
    const latest = (rejected[0]!.reason as StaleKeystoreError).currentKeystore;
    expect(latest?.public.slots[0]?.next_leaf).toBe(1);
    expect(vault.loadKeystore()!.public.slots[0]?.next_leaf).toBe(1);

    const retry = await signWithAegisPqKeystoreFromVault({
      vault,
      expectedKeystore: latest!,
      passphrase: PASS,
      slot: 0,
      message,
      wasm: fakeWasm(),
    });
    expect(retry.reservation).toEqual({ slot: 0, slotOffset: 1, leafIdx: 1 });
    expect(vault.loadKeystore()!.public.slots[0]?.next_leaf).toBe(2);
  });

  it('fails closed without Web Locks: no operation, no signing, no storage writes', async () => {
    setTestNavigator({});
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage);
    const ks = await makeKeystore(0x52);
    vault.saveKeystore(ks);
    const snapshot = vault.loadKeystore()!;
    const setItem = jest.spyOn(storage, 'setItem');
    let operationRan = false;
    await expect(
      withAegisKeystoreLock(async () => {
        operationRan = true;
        return 1;
      })
    ).rejects.toBeInstanceOf(KeystoreLockUnavailableError);
    expect(operationRan).toBe(false);

    let signCalls = 0;
    const countingWasm: AegisWasmLike = {
      ...fakeWasm(),
      signWots: (params) => {
        signCalls += 1;
        return fakeWasm().signWots(params);
      },
    };
    const message = {
      workchain: 0,
      contractAddr: new Uint8Array(32).fill(0x44),
      networkId: -239,
      validUntil: NOW_VALID_UNTIL,
      payloadHash: new Uint8Array(32).fill(0x55),
    };
    await expect(
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: snapshot,
        passphrase: PASS,
        slot: 0,
        message,
        wasm: countingWasm,
      })
    ).rejects.toBeInstanceOf(KeystoreLockUnavailableError);
    expect(signCalls).toBe(0);
    expect(setItem).not.toHaveBeenCalled();
    expect(vault.loadKeystore()).toEqual(ks);
  });

  it('mid-flight draft mutation during signing aborts with zero WOTS leaf reservation', async () => {
    installSerialLocks();
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage);
    const ks = await makeKeystore(0x53);
    await saveAegisPqKeystoreToVaultLocked({
      vault,
      keystore: ks,
      expectedKeystore: null,
      backupConfirmed: true,
    });
    const signSpy = jest.spyOn(pqKeystoreModule, 'signWithAegisPqKeystoreFromVault');
    const gate = deferred<any>();
    const { ctx, state } = makeDemoTradeCtx({
      state: {
        action: 'borrow',
        amountInput: '1',
        unlockedKeystore: ks,
        unlockedPassphrase: PASS,
        keystoreVault: vault,
      },
      ctx: {
        keystoreVault: vault,
        walletMode: 'watch',
        runKytScreenedAction: async () => ({
          allowed: true,
          result: await gate.promise,
        }),
      },
    });
    const actions = createTradeActions(ctx);
    const task = actions.handleSignAndBuild();
    await flushMicrotasks();
    expect(state.busy).toBeTruthy();
    // User edits the amount while KYT/signing preflight is in flight.
    state.amountInput = '2';
    gate.resolve(undefined);
    await task;
    expect(signSpy).not.toHaveBeenCalled();
    expect(vault.loadKeystore()!.public.slots[0]?.next_leaf).toBe(0);
    expect(state.unlockedKeystore!.public.slots[0]?.next_leaf).toBe(0);
    expect(state.built).toBeNull();
    expect(state.signError).toMatch(/changed|draft|изменился/i);
    expect(state.buildError).toMatch(/changed|draft|изменился/i);
    expect(state.busy).toBeNull();
  });

  it('pendingTradeTx binds to the submitted draft snapshot when draft is edited during wallet confirmation', async () => {
    const { ctx, state } = makeDemoTradeCtx({
      state: {
        action: 'supply',
        amountInput: '1',
        exitIsCol: true,
        walletMode: 'tonconnect',
        built: makeSignedSupplyBuilt(),
      },
      ctx: {
        walletMode: 'tonconnect',
        walletConnectedChain: () => '-3',
      },
    });
    const sendDeferred = deferred<void>();
    const sendFn = jest.fn(() => sendDeferred.promise);
    (ctx as any).walletSendTransaction = sendFn;
    const actions = createTradeActions(ctx);
    const task = actions.handleTonConnectSend();
    await flushMicrotasks(20);
    expect(sendFn).toHaveBeenCalledTimes(1);
    // Draft changes while the wallet confirmation is pending.
    state.amountInput = '999';
    state.exitIsCol = false;
    sendDeferred.resolve();
    await task;
    expect(state.pendingTradeTx).toMatchObject({
      marketId: 0,
      action: 'supply',
      amountInput: '1',
    });
    expect(state.pendingTradeTx.amountInput).not.toBe('999');
    expect(state.pendingTradeTx.amountLabel).toContain('USDT');
    expect(state.pendingTradeTx.amountLabel).not.toContain('999');
    expect(state.lastTxSent).toBe(true);
    expect(state.built).toBeNull();
    expect(state.signError).toMatch(/changed|draft|изменился/i);
  });

  it('prevents duplicate/concurrent TON Connect Send submission', async () => {
    const sendDeferred = deferred<void>();
    const sendFn = jest.fn(() => sendDeferred.promise);
    const { ctx, state } = makeDemoTradeCtx({
      state: {
        action: 'supply',
        amountInput: '1',
        built: makeSignedSupplyBuilt(),
      },
      ctx: {
        walletMode: 'tonconnect',
        walletConnectedChain: () => '-3',
      },
    });
    (ctx as any).walletSendTransaction = sendFn;
    const actions = createTradeActions(ctx);
    const first = actions.handleTonConnectSend();
    await flushMicrotasks(20);
    expect(sendFn).toHaveBeenCalledTimes(1);
    // Concurrent call while busy must return immediately.
    await actions.handleTonConnectSend();
    expect(sendFn).toHaveBeenCalledTimes(1);
    sendDeferred.resolve();
    await first;
    expect(state.pendingTradeTx).not.toBeNull();
    // Immediate duplicate submit for same market/action/amount is suppressed.
    await actions.handleTonConnectSend();
    expect(sendFn).toHaveBeenCalledTimes(1);
  });

  it('landing main.ts captures draftSnapshot amount/exitIsCol before await sendFn (source contract)', () => {
    const sendFn = sliceBetween(
      mainSrc,
      'async function handleTonConnectSend(): Promise<void>',
      'function bytesToHexLowerLocal'
    );
    const awaitIdx = sendFn.indexOf('await sendFn(request);');
    const amountIdx = sendFn.indexOf('const sentAmountInput = draftSnapshot.amountInput;');
    const exitIdx = sendFn.indexOf('const sentExitIsCol = draftSnapshot.exitIsCol;');
    expect(awaitIdx).toBeGreaterThan(-1);
    expect(amountIdx).toBeGreaterThan(-1);
    expect(exitIdx).toBeGreaterThan(-1);
    expect(amountIdx).toBeLessThan(awaitIdx);
    expect(exitIdx).toBeLessThan(awaitIdx);
    const afterAwait = sendFn.slice(awaitIdx);
    expect(afterAwait).not.toContain('state.amountInput');
    expect(afterAwait).not.toContain('state.exitIsCol');
    expect(afterAwait).toContain('built.isCol ?? sentExitIsCol');
    expect(afterAwait).toContain('amountInput: sentAmountInput');
  });

  it('migration builders fail closed at the exact deadline boundary and remain open before it', () => {
    const deadline = 1_800_000_000;
    const marketAtDeadline = {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: v2PoolAddr.toRawString(),
      activeCodeHash: '9c'.repeat(32),
      sunsetVersion: 1,
      sunsetPoolAddr: v1PoolAddr.toRawString(),
      migrationDeadline: deadline,
    };
    expect(isMigrationDeadlineExpired(deadline, deadline)).toBe(true);
    expect(isMigrationDeadlineExpired(deadline, deadline - 1)).toBe(false);
    for (const nowSec of [deadline, deadline + 30]) {
      expect(() =>
        buildMigrationStep1ExitTx({
          registryMarket: marketAtDeadline as any,
          asset: 'repay',
          opId: 1n,
          amount: 1_000_000n,
          owner: ownerAddr,
          recipient: ownerAddr,
          liveMode: true,
          nowSec,
        })
      ).toThrow(/deadline/i);
      expect(() =>
        buildMigrationStep2DepositTx({
          registryMarket: marketAtDeadline as any,
          asset: 'sup',
          opId: 1n,
          amount: 1_000_000n,
          owner: ownerAddr,
          recipient: ownerAddr,
          liveMode: true,
          nowSec,
        })
      ).toThrow(/deadline/i);
    }
    const draft: MigrationDraftSnapshot = {
      marketId: 0,
      asset: 'repay',
      amount: '100',
      recipient: recipientAddr.toRawString(),
      owner: ownerAddr.toRawString(),
    };
    const built = buildMigrationStep1ExitTx({
      registryMarket: marketAtDeadline as any,
      asset: 'repay',
      opId: 7n,
      amount: 100_000_000n,
      owner: ownerAddr,
      recipient: recipientAddr,
      draftSnapshot: draft,
      liveMode: true,
      nowSec: deadline - 1,
    });
    expect(built.draftSnapshot).toEqual(draft);
    const step2 = buildMigrationStep2DepositTx({
      registryMarket: marketAtDeadline as any,
      asset: 'sup',
      opId: 8n,
      amount: 100_000_000n,
      owner: ownerAddr,
      recipient: recipientAddr,
      liveMode: true,
      nowSec: deadline - 1,
    });
    expect(step2.step).toBe('deposit');
  });

  it('migration TON Connect Send blocks an expired deadline that elapses during KYT screening', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const deadline = nowSec + 1;
    const market = {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: v2PoolAddr.toRawString(),
      activeCodeHash: '9c'.repeat(32),
      sunsetVersion: 1,
      sunsetPoolAddr: v1PoolAddr.toRawString(),
      migrationDeadline: deadline,
    };
    const snapshot: MigrationDraftSnapshot = {
      marketId: 0,
      asset: 'repay',
      amount: '100',
      recipient: recipientAddr.toRawString(),
      owner: ownerAddr.toRawString(),
    };
    const built = buildMigrationStep1ExitTx({
      registryMarket: market as any,
      asset: 'repay',
      opId: 11n,
      amount: 100_000_000n,
      owner: ownerAddr,
      recipient: recipientAddr,
      draftSnapshot: snapshot,
      liveMode: true,
      nowSec,
    });
    let fakeNowSec = nowSec;
    const nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => fakeNowSec * 1000);
    try {
      const send = jest.fn(async () => ({}));
      const gate = deferred<void>();
      const state: any = {
        mode: 'testnet',
        busy: null,
        registry: {
          protocolVersion: 2,
          minClientVersion: 2,
          guardianAddr: ownerAddr.toRawString(),
          oracleAddr: ownerAddr.toRawString(),
          wtonMasterAddr: ownerAddr.toRawString(),
          markets: [market],
        },
        migrationMarketId: 0,
        migrationStep1: built,
        migrationStep2: null,
        migrationStep1Asset: 'repay',
        migrationStep1Amount: '100',
        migrationStep2Asset: 'col',
        migrationStep2Amount: '100',
        migrationError: null,
        migrationStep1Sent: false,
        migrationStep2Sent: false,
        recipientInput: recipientAddr.toRawString(),
        walletNotice: null,
      };
      const ctx: any = {
        state,
        tr: (_ru: string, en: string) => en,
        rerender: jest.fn(),
        showToast: jest.fn(),
        walletAddressRaw: () => ownerAddr.toRawString(),
        walletMode: 'tonconnect',
        walletSendTransaction: send,
        walletConnectedChain: () => '-3',
        currentNetworkId: () => -3,
        resolveTonConnectDestination: () => ({ address: v1PoolAddr, error: null }),
        runKytScreenedAction: async (_actors: unknown, _label: unknown, action: any) => {
          await gate.promise;
          return { allowed: true, screening: {} as any, result: await action() };
        },
      };
      const task = actionMigrationTonConnectSend(ctx as SettingsPanelsContext, 'step1');
      await flushMicrotasks();
      expect(send).not.toHaveBeenCalled();
      // Deadline passes while KYT screening is in flight.
      fakeNowSec = deadline;
      gate.resolve();
      await task;
      expect(send).not.toHaveBeenCalled();
      expect(state.migrationError).toMatch(/deadline|срок/i);
      expect(state.migrationStep1Sent).toBe(false);
      expect(state.busy).toBeNull();
    } finally {
      nowSpy.mockRestore();
    }
  });

  it('migration TON Connect Send rejects a draft mutated during KYT and never calls send', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const market = {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: v2PoolAddr.toRawString(),
      activeCodeHash: '9c'.repeat(32),
      sunsetVersion: 1,
      sunsetPoolAddr: v1PoolAddr.toRawString(),
      migrationDeadline: nowSec + 3600,
    };
    const snapshot: MigrationDraftSnapshot = {
      marketId: 0,
      asset: 'repay',
      amount: '100',
      recipient: recipientAddr.toRawString(),
      owner: ownerAddr.toRawString(),
    };
    const built = buildMigrationStep1ExitTx({
      registryMarket: market as any,
      asset: 'repay',
      opId: 12n,
      amount: 100_000_000n,
      owner: ownerAddr,
      recipient: recipientAddr,
      draftSnapshot: snapshot,
      liveMode: true,
      nowSec,
    });
    const send = jest.fn(async () => ({}));
    const gate = deferred<void>();
    const state: any = {
      mode: 'testnet',
      busy: null,
      registry: {
        protocolVersion: 2,
        minClientVersion: 2,
        guardianAddr: ownerAddr.toRawString(),
        oracleAddr: ownerAddr.toRawString(),
        wtonMasterAddr: ownerAddr.toRawString(),
        markets: [market],
      },
      migrationMarketId: 0,
      migrationStep1: built,
      migrationStep2: null,
      migrationStep1Asset: 'repay',
      migrationStep1Amount: '100',
      migrationStep2Asset: 'col',
      migrationStep2Amount: '100',
      migrationError: null,
      migrationStep1Sent: false,
      migrationStep2Sent: false,
      recipientInput: recipientAddr.toRawString(),
      walletNotice: null,
    };
    const ctx: any = {
      state,
      tr: (_ru: string, en: string) => en,
      rerender: jest.fn(),
      showToast: jest.fn(),
      walletAddressRaw: () => ownerAddr.toRawString(),
      walletMode: 'tonconnect',
      walletSendTransaction: send,
      walletConnectedChain: () => '-3',
      currentNetworkId: () => -3,
      resolveTonConnectDestination: () => ({ address: v1PoolAddr, error: null }),
      runKytScreenedAction: async (_actors: unknown, _label: unknown, action: any) => {
        await gate.promise;
        return { allowed: true, screening: {} as any, result: await action() };
      },
    };
    const task = actionMigrationTonConnectSend(ctx as SettingsPanelsContext, 'step1');
    await flushMicrotasks();
    state.migrationStep1Amount = '101';
    gate.resolve();
    await task;
    expect(send).not.toHaveBeenCalled();
    expect(state.migrationError).toMatch(/changed|draft|изменился/i);
    expect(state.migrationStep1Sent).toBe(false);
  });
});

// ===========================================================================
// 5. Lifecycle & cleanup sanity
// ===========================================================================
describe('Wave 4B chaos — lifecycle and cleanup sanity', () => {
  it('pagehide handlers clear intervals/timers, destroy shader + auto-lock and wipe secrets/password DOM', () => {
    const mainPagehide = sliceBetween(
      mainSrc,
      "window.addEventListener('pagehide', () => {",
      "window.addEventListener('keydown'"
    );
    expect(mainPagehide).toContain('clearInterval(dataRefreshTimer)');
    expect(mainPagehide).toContain('dataRefreshTimer = null');
    expect(mainPagehide).toContain('clearInterval(livePricesTimer)');
    expect(mainPagehide).toContain('livePricesTimer = null');
    expect(mainPagehide).toContain('keystoreAutoLock.destroy()');
    expect(mainPagehide).toContain('shaderHandle.destroy()');
    expect(mainPagehide).toContain("document.getElementById('keystore-password')");
    expect(mainPagehide).toContain("passwordInput.value = ''");
    expect(mainPagehide).toContain('state.unlockedKeystore = null');
    expect(mainPagehide).toContain("state.unlockedPassphrase = ''");
    expect(mainPagehide).toContain('state.unlockedPassphraseKey = null');
    expect(mainPagehide).toContain("state.keystoreExportText = ''");
    expect(mainPagehide).toContain('state.lastSign = null');

    const appPagehide = sliceBetween(
      appMainSrc,
      "window.addEventListener('pagehide', () => {",
      "document.addEventListener('visibilitychange'"
    );
    expect(appPagehide).toContain('clearInterval(dataRefreshTimer)');
    expect(appPagehide).toContain('clearInterval(livePricesTimer)');
    expect(appPagehide).toContain('clearPostSendRefreshTimers()');
    expect(appPagehide).toContain('clearTimeout(toastTimer)');
    expect(appPagehide).toContain('keystoreAutoLock.destroy()');
    expect(appPagehide).toContain('clearUnlockedKeystoreMemory()');
    expect(appPagehide).toContain('shaderHandle.destroy()');

    const mainPasswordReader = sliceBetween(
      mainSrc,
      'function readVaultPasswordAndRun',
      'function keystoreOverwriteWarningText'
    );
    const mainClearIdx = mainPasswordReader.indexOf("input.value = ''");
    const mainActionIdx = mainPasswordReader.indexOf('Promise.resolve(action(pw))');
    expect(mainClearIdx).toBeGreaterThan(-1);
    expect(mainActionIdx).toBeGreaterThan(mainClearIdx);

    const settingsPasswordReader = sliceBetween(
      settingsSrc,
      'function readPasswordAndRun(',
      'function localizeActionLabelText'
    );
    const settingsClearIdx = settingsPasswordReader.indexOf("passwordInput.value = ''");
    const settingsActionIdx = settingsPasswordReader.indexOf('Promise.resolve(action(pw))');
    expect(settingsClearIdx).toBeGreaterThan(-1);
    expect(settingsActionIdx).toBeGreaterThan(settingsClearIdx);
  });

  it('createKeystoreAutoLock.destroy removes all listeners and clears pending timers', () => {
    jest.useFakeTimers();
    const makeTarget = () => {
      const active = new Map<string, Set<unknown>>();
      return {
        active,
        addEventListener(type: string, fn: unknown) {
          if (!active.has(type)) active.set(type, new Set());
          active.get(type)!.add(fn);
        },
        removeEventListener(type: string, fn: unknown) {
          active.get(type)?.delete(fn);
        },
        count() {
          let total = 0;
          for (const set of active.values()) total += set.size;
          return total;
        },
      };
    };
    const win = makeTarget();
    const doc = makeTarget();
    const lock = jest.fn();
    const controller = createKeystoreAutoLock({
      win: win as any,
      doc: { ...doc, hidden: false } as any,
      hasUnlocked: () => true,
      lock,
      idleMs: 1000,
    });
    expect(win.count()).toBeGreaterThan(0);
    expect(doc.count()).toBeGreaterThan(0);
    expect(jest.getTimerCount()).toBeGreaterThan(0);
    controller.destroy();
    expect(win.count()).toBe(0);
    expect(doc.count()).toBe(0);
    expect(jest.getTimerCount()).toBe(0);
    jest.advanceTimersByTime(10_000);
    expect(lock).not.toHaveBeenCalled();
    controller.lockNow();
    expect(lock).not.toHaveBeenCalled();
  });

  it('initAsciiShader.destroy cancels rAF and removes all window/document listeners', () => {
    const savedWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const savedDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
    const savedCanvas = Object.getOwnPropertyDescriptor(globalThis, 'HTMLCanvasElement');
    const savedRaf = Object.getOwnPropertyDescriptor(globalThis, 'requestAnimationFrame');
    const savedCancel = Object.getOwnPropertyDescriptor(globalThis, 'cancelAnimationFrame');
    const restoreGlobal = (key: string, descriptor: PropertyDescriptor | undefined) => {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete (globalThis as any)[key];
    };
    try {
      const winListeners = new Map<string, Set<unknown>>();
      const docListeners = new Map<string, Set<unknown>>();
      const add = (map: Map<string, Set<unknown>>) => (type: string, fn: unknown) => {
        if (!map.has(type)) map.set(type, new Set());
        map.get(type)!.add(fn);
      };
      const remove = (map: Map<string, Set<unknown>>) => (type: string, fn: unknown) => {
        map.get(type)?.delete(fn);
      };
      const countListeners = (map: Map<string, Set<unknown>>) => {
        let total = 0;
        for (const set of map.values()) total += set.size;
        return total;
      };
      class FakeCanvas {}
      const scheduled = new Map<number, FrameRequestCallback>();
      const canceled: number[] = [];
      let nextId = 0;
      const ctx2d = {
        fillStyle: '',
        font: '',
        textBaseline: '',
        fillRect: jest.fn(),
        fillText: jest.fn(),
      };
      const canvas: any = Object.create(FakeCanvas.prototype);
      canvas.width = 0;
      canvas.height = 0;
      canvas.attributes = [];
      canvas.getContext = (type: string) => (type === '2d' ? ctx2d : null);
      canvas.addEventListener = jest.fn();
      canvas.removeEventListener = jest.fn();
      canvas.parentNode = null;

      (globalThis as any).HTMLCanvasElement = FakeCanvas;
      (globalThis as any).requestAnimationFrame = (cb: FrameRequestCallback) => {
        nextId += 1;
        scheduled.set(nextId, cb);
        return nextId;
      };
      (globalThis as any).cancelAnimationFrame = (id: number) => {
        canceled.push(id);
        scheduled.delete(id);
      };
      (globalThis as any).document = {
        hidden: false,
        getElementById: () => canvas,
        addEventListener: add(docListeners),
        removeEventListener: remove(docListeners),
        createElement: () => canvas,
      };
      (globalThis as any).window = {
        innerWidth: 1280,
        innerHeight: 720,
        devicePixelRatio: 1,
        scrollY: 0,
        addEventListener: add(winListeners),
        removeEventListener: remove(winListeners),
      };

      const handle = initAsciiShader({ preset: 'app' });
      expect(countListeners(winListeners)).toBeGreaterThan(0);
      expect(countListeners(docListeners)).toBeGreaterThan(0);
      expect(scheduled.size).toBe(1);
      const scheduledId = Array.from(scheduled.keys())[0]!;

      handle.destroy();
      expect(canceled).toContain(scheduledId);
      expect(scheduled.size).toBe(0);
      expect(countListeners(winListeners)).toBe(0);
      expect(countListeners(docListeners)).toBe(0);
      // Idempotent destroy leaves no handles behind.
      handle.destroy();
      expect(countListeners(winListeners)).toBe(0);
      expect(countListeners(docListeners)).toBe(0);
    } finally {
      restoreGlobal('window', savedWindow);
      restoreGlobal('document', savedDocument);
      restoreGlobal('HTMLCanvasElement', savedCanvas);
      restoreGlobal('requestAnimationFrame', savedRaf);
      restoreGlobal('cancelAnimationFrame', savedCancel);
    }
  });
});
