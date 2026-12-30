import * as fs from 'fs';
import * as path from 'path';
import { Address, beginCell } from '@ton/core';
import {
  AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY,
  AEGIS_KEYSTORE_LOCK_NAME,
  AEGIS_KEYSTORE_STORAGE_KEY,
  AEGIS_SELECTED_SLOT_STORAGE_KEY,
  AegisPqKeystoreVault,
  BackupConfirmationRequiredError,
  PqOnchainReconciliationError,
  StaleKeystoreError,
  assertAegisPqPublicStateMonotonic,
  clearAegisPqKeystoreVaultLocked,
  createAegisPqKeystore,
  decryptAegisPqKeystore,
  exportAegisPqKeystoreFromVaultLocked,
  exportAegisPqKeystoreJson,
  importAegisPqPassphraseKey,
  isPqPassphraseKey,
  loadSelectedPqSlot,
  mergeAegisSlotCounters,
  reconcileAegisPqKeystoreWithOnchainStateFromVault,
  reconcileAegisPqPublicWithOnchain,
  reencryptAegisPqKeystore,
  reserveNextAegisPqKeystoreLeaf,
  resolveAegisPqSignatureMeters,
  resolveAvailableSigningSlot,
  saveAegisPqKeystoreToVaultLocked,
  saveSelectedPqSlot,
  setAegisPqKeystoreBackupConfirmedLocked,
  signWithAegisPqKeystoreFromVault,
  type AegisPqKeystoreV1,
  type AegisWasmLike,
  type StorageLike,
} from '../src/tma/src/pqKeystore';
import {
  buildPqKeyModal,
} from '../src/tma/src/app/pqKeyModal';
import { buildRecoveryModal } from '../src/tma/src/app/recoveryModal';
import {
  parseOnchainPqStateResponse,
  type OnchainPqStateResult,
} from '../src/tma/src/app/onchainHistory';
import {
  precheckRestoredKeystoreAgainstOnchain,
  reconcileKeystoreAcrossOnchainPositions,
  reconcileKeystoreForOnchainPosition,
} from '../src/tma/src/app/pqOnchainGate';
import * as pqOnchainGate from '../src/tma/src/app/pqOnchainGate';
import {
  buildPosInitPrompt,
  buildTerminalBuilderCard,
  buildTxReceiptCard,
  checkAmountAgainstAvailableBalance,
  createTradeActions,
  evaluateUnsafeActionGuard,
  fillTradePreview,
  humanizePreSignError,
  isLivePricesSnapshotFresh,
  LIVE_PRICES_MAX_AGE_SEC,
  prepareBuildParams,
  resolveActiveMarketPqRootMismatch,
  resolveGuardMarketPricesUsd,
  type TradeViewContext,
} from '../src/tma/src/app/tradeView';
import {
  buildPosRotateRootPayloadHash,
  buildPosRotateRootTx,
  buildTransaction,
  computeAutoBorrowMaxDebtShares,
  computeAutoShareWithdrawMinAssetsOut,
  OP_POS_ROTATE_ROOT,
  validateActionPreSign,
} from '../src/tma/src/txBuilder';
import { getAvailableActionBalance } from '../src/tma/src/app/localLedger';
import {
  clearLivePricesCache,
  fetchWalletTokenBalances,
  type LiveMarketPricesSnapshot,
  type WalletTokenBalances,
} from '../src/tma/src/livePrices';
import {
  DEMO_MARKETS,
  computeMarketMetrics,
  parseUserPositionRecord,
  type MarketTelemetry,
  type UserPositionRecord,
} from '../src/tma/src/apiClient';
import {
  clearSwapPostSendTimers,
  createSwapViewState,
  executeSwap,
  type SwapViewContext,
} from '../src/tma/src/app/swapView';
import * as stonfiClient from '../src/tma/src/stonfiClient';
import type { StonFiSwapSimulation } from '../src/tma/src/stonfiClient';
import { createKeystoreAutoLock } from '../src/tma/src/app/keystoreAutoLock';
import {
  actionCreateEncryptedKeystore,
  actionExportKeystore,
  actionImportKeystore,
  actionReconcileKeystoreFromVault,
  actionRefreshData,
  actionUnlockKeystore,
} from '../src/tma/src/app/settingsPanels';
import { createHash } from 'crypto';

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

function installLocks(): { calls: string[] } {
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

const PASS = 'audit-86r-test-passphrase';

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

async function makeKeystore(seed = 0x11, height = 4): Promise<AegisPqKeystoreV1> {
  return createAegisPqKeystore({
    masterSeed: new Uint8Array(32).fill(seed),
    pkSeed: new Uint8Array(32).fill(seed + 1),
    height,
    passphrase: PASS,
    wasm: fakeWasm(),
  });
}

function makeOnchainSlots(
  slots: Array<{ nextLeaf: number; bitmap: bigint }>
): Array<{ slot: number; nextLeaf: number; bitmap: string }> {
  return slots.map((s, slot) => ({
    slot,
    nextLeaf: s.nextLeaf,
    bitmap: `0x${s.bitmap.toString(16).padStart(16, '0')}`,
  }));
}

function makeLiveSnapshot(nowSec: number, ton = 5, usdt = 1): LiveMarketPricesSnapshot {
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
    TON: entry('TON', ton),
    tsTON: entry('tsTON', ton),
    USDT: entry('USDT', usdt),
    tstonPerTon: 1,
    sourcesUsed: ['tonapi'],
    fetchedAtSec: nowSec,
  } as unknown as LiveMarketPricesSnapshot;
}

const REAL_POSITION_ADDRESS = `0:${'63'.repeat(32)}`;

describe('Audit 86r — C1 locked vault writes, CAS and export preservation', () => {
  beforeEach(() => {
    installLocks();
  });
  afterEach(() => {
    restoreTestNavigator();
  });

  it('serializes writes under Web Lock and rejects stale/regressed keystores', async () => {
    const lock = installLocks();
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    const ks = await makeKeystore(0x11);
    vault.saveKeystore(ks);
    const advanced = await reserveNextAegisPqKeystoreLeaf({
      vault,
      expectedKeystore: ks,
      passphrase: PASS,
      slot: 0,
    });
    expect(advanced.keystore.public.slots[0].next_leaf).toBe(1);
    expect(lock.calls.every((name) => name === AEGIS_KEYSTORE_LOCK_NAME)).toBe(true);
    const rawAdvanced = storage.getItem(AEGIS_KEYSTORE_STORAGE_KEY);

    await expect(
      saveAegisPqKeystoreToVaultLocked({
        vault,
        keystore: ks,
        expectedKeystore: ks,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    await expect(
      saveAegisPqKeystoreToVaultLocked({
        vault,
        keystore: ks,
        expectedKeystore: advanced.keystore,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    expect(storage.getItem(AEGIS_KEYSTORE_STORAGE_KEY)).toBe(rawAdvanced);
  });

  it('exports a fresh re-encryption of the latest vault without overwriting advanced counters', async () => {
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    const staleSnapshot = await makeKeystore(0x19);
    vault.saveKeystore(staleSnapshot);
    const advanced = await reserveNextAegisPqKeystoreLeaf({
      vault,
      expectedKeystore: staleSnapshot,
      passphrase: PASS,
      slot: 2,
    });
    const rawAdvanced = storage.getItem(AEGIS_KEYSTORE_STORAGE_KEY);
    const exported = await exportAegisPqKeystoreFromVaultLocked({
      vault,
      passphrase: PASS,
      fallbackKeystore: staleSnapshot,
    });
    expect(exported.latest.public.slots[2].next_leaf).toBe(1);
    expect(exported.keystore.public.slots[2].next_leaf).toBe(1);
    expect(exported.keystore.crypto.salt_hex).not.toBe(advanced.keystore.crypto.salt_hex);
    expect(exported.json).toContain('"next_leaf": 1');
    // Storage was not replaced by the stale/in-memory snapshot.
    expect(storage.getItem(AEGIS_KEYSTORE_STORAGE_KEY)).toBe(rawAdvanced);
    expect(vault.loadKeystore()!.public.slots[2].next_leaf).toBe(1);
  });

  it('requires explicit allowReplace + matching CAS to replace a different keystore', async () => {
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    const ks1 = await makeKeystore(0x21);
    const ks2 = await makeKeystore(0x31);
    vault.saveKeystore(ks1);
    await expect(
      saveAegisPqKeystoreToVaultLocked({
        vault,
        keystore: ks2,
        expectedKeystore: ks1,
        allowReplace: false,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    await expect(
      saveAegisPqKeystoreToVaultLocked({
        vault,
        keystore: ks2,
        expectedKeystore: null,
        allowReplace: true,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    const saved = await saveAegisPqKeystoreToVaultLocked({
      vault,
      keystore: ks2,
      expectedKeystore: ks1,
      allowReplace: true,
    });
    expect(saved.public.root_hex).toBe(ks2.public.root_hex);
    expect(vault.loadKeystore()!.public.root_hex).toBe(ks2.public.root_hex);
  });
});

describe('Audit 86r — C2 getPqState 13-slot decode and monotonic reconciliation', () => {
  beforeEach(() => {
    installLocks();
  });
  afterEach(() => {
    restoreTestNavigator();
  });

  function fullStack(ks: AegisPqKeystoreV1, slots: Array<{ nextLeaf: number; bitmap: string }>) {
    const num = (v: bigint | number | string) => ({
      type: 'num',
      num: typeof v === 'bigint' ? v.toString() : String(v),
    });
    return {
      success: true,
      exit_code: 0,
      stack: [
        num(BigInt(`0x${ks.public.root_hex}`)),
        num(BigInt(`0x${ks.public.pk_seed_hex}`)),
        num(ks.public.height),
        num(-239),
        num(0),
        ...slots.flatMap((s) => [num(s.nextLeaf), num(BigInt(s.bitmap))]),
      ],
    };
  }

  it('decodes all 13 getPqState stack items including four (nextLeaf, bitmap) pairs', async () => {
    const ks = await makeKeystore(0x41);
    const payload = fullStack(ks, [
      { nextLeaf: 1, bitmap: '0x1' },
      { nextLeaf: 3, bitmap: '0x5' },
      { nextLeaf: 0, bitmap: '0x0' },
      { nextLeaf: 2, bitmap: '0x3' },
    ]);
    const parsed = parseOnchainPqStateResponse(payload);
    expect(parsed).toEqual({
      initialized: true,
      xmssRootHex: ks.public.root_hex,
      xmssHeight: ks.public.height,
      networkId: -239,
      slots: [
        { slot: 0, nextLeaf: 1, bitmap: '0x0000000000000001' },
        { slot: 1, nextLeaf: 3, bitmap: '0x0000000000000005' },
        { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
        { slot: 3, nextLeaf: 2, bitmap: '0x0000000000000003' },
      ],
    });
    // Malformed slot pair is omitted (fail closed downstream), not guessed as zero.
    const bad = fullStack(ks, [
      { nextLeaf: 1, bitmap: '0x1' },
      { nextLeaf: 99999, bitmap: '0x0' },
      { nextLeaf: 0, bitmap: '0x0' },
      { nextLeaf: 0, bitmap: '0x0' },
    ]);
    const parsedBad = parseOnchainPqStateResponse(bad);
    expect(parsedBad).not.toBeNull();
    expect(parsedBad!.slots).toBeUndefined();
  });

  it('merges slot counters monotonically and rejects root/height/slot risk', async () => {
    expect(mergeAegisSlotCounters(0, 0n, 5, 0x1fn)).toEqual({
      nextLeaf: 5,
      bitmap: 0x1fn,
    });
    // Local ahead of chain keeps local advancement while importing chain bits.
    expect(mergeAegisSlotCounters(7, 0x7fn, 3, 0x7n)).toEqual({
      nextLeaf: 7,
      bitmap: 0x7fn,
    });
    const ks = await makeKeystore(0x51);
    const ahead: OnchainPqStateResult = {
      initialized: true,
      xmssRootHex: ks.public.root_hex,
      xmssHeight: ks.public.height,
      networkId: -239,
      slots: makeOnchainSlots([
        { nextLeaf: 3, bitmap: 0x7n },
        { nextLeaf: 0, bitmap: 0n },
        { nextLeaf: 1, bitmap: 0x1n },
        { nextLeaf: 0, bitmap: 0n },
      ]),
    };
    const reconciled = reconcileAegisPqPublicWithOnchain(ks.public, ahead);
    expect(reconciled.slots[0].next_leaf).toBe(3);
    expect(reconciled.slots[0].bitmap).toBe('0x0000000000000007');
    expect(reconciled.slots[2].next_leaf).toBe(1);
    expect(() =>
      reconcileAegisPqPublicWithOnchain(ks.public, {
        ...ahead,
        xmssRootHex: 'ff'.repeat(32),
      })
    ).toThrow(PqOnchainReconciliationError);
    expect(() =>
      reconcileAegisPqPublicWithOnchain(ks.public, {
        ...ahead,
        xmssHeight: 12,
      })
    ).toThrow(PqOnchainReconciliationError);
    expect(() =>
      reconcileAegisPqPublicWithOnchain(ks.public, {
        ...ahead,
        slots: undefined,
      })
    ).toThrow(PqOnchainReconciliationError);
  });

  it('fast-forwards the encrypted vault on chain state, rejects stale CAS and fails closed on missing state', async () => {
    const ks = await makeKeystore(0x61);
    const vault = new AegisPqKeystoreVault(new MemoryStorage(), AEGIS_KEYSTORE_STORAGE_KEY);
    vault.saveKeystore(ks);
    const onchain: OnchainPqStateResult = {
      initialized: true,
      xmssRootHex: ks.public.root_hex,
      xmssHeight: ks.public.height,
      networkId: -239,
      slots: makeOnchainSlots([
        { nextLeaf: 2, bitmap: 0x3n },
        { nextLeaf: 0, bitmap: 0n },
        { nextLeaf: 0, bitmap: 0n },
        { nextLeaf: 0, bitmap: 0n },
      ]),
    };
    await expect(
      reconcileAegisPqKeystoreWithOnchainStateFromVault({
        vault,
        expectedKeystore: ks,
        passphrase: PASS,
        onchainState: null,
      })
    ).rejects.toBeInstanceOf(PqOnchainReconciliationError);
    const res = await reconcileAegisPqKeystoreWithOnchainStateFromVault({
      vault,
      expectedKeystore: ks,
      passphrase: PASS,
      onchainState: onchain,
    });
    expect(res.updated).toBe(true);
    expect(res.keystore.public.slots[0].next_leaf).toBe(2);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(2);
    // Stale pre-reconcile snapshot can no longer be used (CAS).
    await expect(
      reconcileAegisPqKeystoreWithOnchainStateFromVault({
        vault,
        expectedKeystore: ks,
        passphrase: PASS,
        onchainState: onchain,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
  });

  it('reconciles a target position via fetched getPqState and prechecks restored backups fail-closed', async () => {
    const ks = await makeKeystore(0x71);
    const vault = new AegisPqKeystoreVault(new MemoryStorage(), AEGIS_KEYSTORE_STORAGE_KEY);
    vault.saveKeystore(ks);
    const payload = fullStack(ks, [
      { nextLeaf: 4, bitmap: '0xf' },
      { nextLeaf: 0, bitmap: '0x0' },
      { nextLeaf: 0, bitmap: '0x0' },
      { nextLeaf: 0, bitmap: '0x0' },
    ]);
    const fetchImpl = (async () => ({
      ok: true,
      status: 200,
      json: async () => payload,
    })) as unknown as typeof fetch;
    const res = await reconcileKeystoreForOnchainPosition({
      vault,
      expectedKeystore: ks,
      passphrase: PASS,
      mode: 'mainnet',
      positionAddress: REAL_POSITION_ADDRESS,
      fetchImpl,
    });
    expect(res.updated).toBe(true);
    expect(res.onchain.slots?.[0]?.nextLeaf).toBe(4);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(4);

    const failFetch = (async () => ({
      ok: false,
      status: 503,
      json: async () => ({}),
    })) as unknown as typeof fetch;
    const ks2 = await makeKeystore(0x72);
    const vault2 = new AegisPqKeystoreVault(new MemoryStorage(), AEGIS_KEYSTORE_STORAGE_KEY);
    vault2.saveKeystore(ks2);
    await expect(
      reconcileKeystoreForOnchainPosition({
        vault: vault2,
        expectedKeystore: ks2,
        passphrase: PASS,
        mode: 'mainnet',
        positionAddress: REAL_POSITION_ADDRESS,
        fetchImpl: failFetch,
      })
    ).rejects.toBeInstanceOf(PqOnchainReconciliationError);

    const precheck = await precheckRestoredKeystoreAgainstOnchain({
      keystore: ks2,
      mode: 'mainnet',
      positions: [{ positionAddress: REAL_POSITION_ADDRESS }],
      fetchImpl: (async () => ({
        ok: true,
        status: 200,
        json: async () => fullStack(ks2, [
          { nextLeaf: 2, bitmap: '0x3' },
          { nextLeaf: 0, bitmap: '0x0' },
          { nextLeaf: 0, bitmap: '0x0' },
          { nextLeaf: 0, bitmap: '0x0' },
        ]),
      })) as unknown as typeof fetch,
    });
    expect(precheck.trailsOnchain).toBe(true);
    await expect(
      precheckRestoredKeystoreAgainstOnchain({
        keystore: ks2,
        mode: 'mainnet',
        positions: [{ positionAddress: REAL_POSITION_ADDRESS }],
        fetchImpl: failFetch,
      })
    ).rejects.toBeInstanceOf(PqOnchainReconciliationError);

    const rec = await reconcileKeystoreAcrossOnchainPositions({
      vault: vault2,
      expectedKeystore: ks2,
      passphrase: PASS,
      mode: 'mainnet',
      positions: [{ positionAddress: REAL_POSITION_ADDRESS }],
      fetchImpl: (async () => ({
        ok: true,
        status: 200,
        json: async () => fullStack(ks2, [
          { nextLeaf: 2, bitmap: '0x3' },
          { nextLeaf: 0, bitmap: '0x0' },
          { nextLeaf: 0, bitmap: '0x0' },
          { nextLeaf: 0, bitmap: '0x0' },
        ]),
      })) as unknown as typeof fetch,
    });
    expect(rec.updated).toBe(true);
    expect(rec.keystore.public.slots[0].next_leaf).toBe(2);
  });
});

describe('Audit 86r — C2 pre-sign/unlock/restore wiring', () => {
  it('wires on-chain reconciliation into trade, migration, unlock and restore flows', () => {
    const trade = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/tradeView.ts'),
      'utf8'
    );
    const settings = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/settingsPanels.ts'),
      'utf8'
    );
    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    expect(trade).toContain('reconcileKeystoreForOnchainPosition');
    expect(settings).toContain('reconcileKeystoreForOnchainPosition');
    expect(settings).toContain('reconcileKeystoreAcrossOnchainPositions');
    expect(main).toContain('reconcileKeystoreForOnchainPosition');
    expect(main).toContain('reconcileKeystoreAcrossOnchainPositions');
    expect(appMain).toContain('precheckRestoredKeystoreAgainstOnchain');
  });
});

function makeGuardContext(overrides: Record<string, unknown> = {}) {
  const market = (overrides.market as MarketTelemetry | undefined) ?? DEMO_MARKETS[0]!;
  const nowSec = Math.floor(Date.now() / 1000);
  const livePrices =
    overrides.livePrices !== undefined ? overrides.livePrices : makeLiveSnapshot(nowSec);
  const record = (overrides.record as UserPositionRecord | null | undefined) ?? {
    marketId: market.marketId,
    marketName: market.name,
    colAmount: '100000000000',
    supAmount: '0',
    debtAmount: '300000000',
    healthFactor: 1.2,
    pendingWdCol: '50000000000000000',
    pendingWdSup: '0',
  };
  const action = (overrides.action as string | undefined) ?? 'borrow';
  const amountInput = (overrides.amountInput as string | undefined) ?? '70';
  const state: any = {
    lang: 'en',
    mode: 'mainnet',
    route: 'trade',
    selectedMarketId: market.marketId,
    action,
    amountInput,
    exitIsCol: true,
    claimIsCol: true,
    oneClickDepositCol: false,
    livePrices,
    walletBalances: overrides.walletBalances ?? null,
    account: { address: '0:abc', positions: record ? [record] : [] },
    built: null,
    buildError: null,
    signError: null,
    busy: null,
    inlinePqPrompt: false,
    unlockedKeystore: null,
    unlockedPassphrase: '',
    openPanels: new Set<string>(),
    terminalMoreOpen: false,
    kytScreening: null,
    guardInput: '0',
    recipientInput: '',
    poolAddressInput: '',
    userPositionAddressInput: '',
    userJettonWalletAddressInput: '',
    wtonMasterInput: '',
    priceDropPct: 0,
    wasmStatus: 'WASM ready',
    localTestApplied: false,
    lastTxSent: false,
    pendingTradeTx: null,
    devModeUnlocked: false,
  };
  const ctx: any = {
    state,
    t: (key: string) => key,
    tr: (_ru: string, en: string) => en,
    sortedMarkets: () => [market],
    currentMarket: () => market,
    currentMetrics: (m: MarketTelemetry) => computeMarketMetrics(m),
    resolveActivePositionRecord: () => record,
    resolveSelectedPoolAddress: () => null,
    walletAddressRaw: () => '0:abc',
    ownerRaw: () => '0:abc',
    walletMode: 'tonconnect',
    walletSendTransaction: null,
    walletConnectedChain: () => '-239',
    currentNetworkId: () => -239,
    showToast: () => undefined,
    rerender: jest.fn(),
    onOpenSettings: () => undefined,
    cancelPendingWalletTx: () => undefined,
    devModeAvailable: () => false,
    nextOpId: () => 1n,
    keystoreVault: null,
    actionDisplayLabel: (action: string) => action,
    invalidateDraft: jest.fn(),
    presetAmountFor: () => '',
    modalMaxAmount: () => '',
    primaryActionLabel: () => 'Borrow',
    onPrimaryAction: () => undefined,
    onTxHistoryLink: () => undefined,
    onResetDraft: () => undefined,
    onPanelToggle: () => undefined,
    onMoreToggle: () => undefined,
    onActionSelect: () => undefined,
    onDismissPendingTradeTx: () => undefined,
    ...((overrides.ctx as Record<string, unknown> | undefined) ?? {}),
  };
  return { ctx: ctx as TradeViewContext, market, record, livePrices, state };
}

describe('Audit 86r — H1 pending collateral excluded from capacity guards', () => {
  it('getAvailableActionBalance uses strictly free collateral for borrow/withdraw/emergency exit', () => {
    const market = { marketId: 0, colSymbol: 'TON', loanSymbol: 'USDT', lltvPct: 77 };
    const balances = { ton: 0, usdt: 0, tston: 0 };
    const position = {
      colTokens: 150,
      freeColTokens: 100,
      effectiveColTokens: 150,
      supTokens: 0,
      debtTokens: 50,
    };
    const borrow = getAvailableActionBalance({
      balances,
      position,
      market,
      action: 'borrow',
      colPriceUsd: 1,
      loanPriceUsd: 1,
    });
    // free 100 * 77% * 0.95 - debt 50 = 23.15 (effective 150 would give 59.725)
    expect(borrow.amount).toBeCloseTo(23.15, 6);
    const withdraw = getAvailableActionBalance({
      balances,
      position,
      market,
      action: 'withdraw_col',
      colPriceUsd: 1,
      loanPriceUsd: 1,
    });
    // free 100 - min col required (1.05*50/0.77 = 68.18) = 31.82
    expect(withdraw.amount).toBeLessThan(32);
    expect(withdraw.amount).toBeGreaterThan(31.5);
    const exit = getAvailableActionBalance({
      balances,
      position,
      market,
      action: 'emergency_exit',
      exitIsCol: true,
      colPriceUsd: 1,
      loanPriceUsd: 1,
    });
    expect(exit.amount).toBe(100);
  });

  it('borrow/withdraw guards and balance checks never count pending withdrawal collateral', () => {
    const { ctx, market } = makeGuardContext({ action: 'borrow', amountInput: '70' });
    const guard = evaluateUnsafeActionGuard(ctx, market);
    expect(guard).not.toBeNull();
    expect(guard!.message).toMatch(/collateral|залог/i);
    const balance = checkAmountAgainstAvailableBalance(ctx, market);
    expect(balance.insufficient).toBe(true);
    // Available borrow capacity is ~65.75 USDT from free 100 TON, not ~148 from 150 TON.
    expect(balance.availableText).not.toBeNull();
    expect(balance.availableText).toContain('65.7');
  });
});

describe('Audit 86r — H2 fail-closed HF price guards with live TTL + oracle fallback', () => {
  it('enforces a TTL on the live price snapshot', () => {
    const nowSec = Math.floor(Date.now() / 1000);
    expect(isLivePricesSnapshotFresh(makeLiveSnapshot(nowSec), nowSec)).toBe(true);
    expect(isLivePricesSnapshotFresh(makeLiveSnapshot(nowSec), nowSec + LIVE_PRICES_MAX_AGE_SEC)).toBe(true);
    expect(
      isLivePricesSnapshotFresh(makeLiveSnapshot(nowSec), nowSec + LIVE_PRICES_MAX_AGE_SEC + 1)
    ).toBe(false);
    expect(isLivePricesSnapshotFresh({ ...makeLiveSnapshot(nowSec), fetchedAtSec: 0 }, nowSec)).toBe(false);
    expect(isLivePricesSnapshotFresh(null, nowSec)).toBe(false);
  });

  it('fails closed for borrow and debt-bearing withdraw when both live and oracle prices are stale/missing', () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const staleMarket = {
      ...DEMO_MARKETS[0]!,
      oracleAgeSec: 9999,
    };
    const staleLive = makeLiveSnapshot(nowSec - LIVE_PRICES_MAX_AGE_SEC - 60);
    const borrowCtx = makeGuardContext({
      market: staleMarket,
      livePrices: staleLive,
      action: 'borrow',
      amountInput: '10',
    });
    const borrowGuard = evaluateUnsafeActionGuard(borrowCtx.ctx, borrowCtx.market);
    expect(borrowGuard).not.toBeNull();
    expect(borrowGuard!.message).toMatch(/price|stale|unavailable|цен/i);
    const borrowBalance = checkAmountAgainstAvailableBalance(borrowCtx.ctx, borrowCtx.market);
    expect(borrowBalance.insufficient).toBe(true);
    expect(borrowBalance.message).toMatch(/price|stale|unavailable|цен/i);

    const withdrawCtx = makeGuardContext({
      market: staleMarket,
      livePrices: staleLive,
      action: 'withdraw_col',
      amountInput: '1',
    });
    const withdrawGuard = evaluateUnsafeActionGuard(withdrawCtx.ctx, withdrawCtx.market);
    expect(withdrawGuard).not.toBeNull();
    expect(withdrawGuard!.message).toMatch(/price|stale|unavailable|цен/i);
    const withdrawBalance = checkAmountAgainstAvailableBalance(withdrawCtx.ctx, withdrawCtx.market);
    expect(withdrawBalance.insufficient).toBe(true);
    expect(withdrawBalance.message).toMatch(/price|stale|unavailable|цен/i);

    // Missing explicit indexer oracle prices with stale live snapshot also fail closed.
    const noOracleMarket = {
      ...DEMO_MARKETS[0]!,
      oracleAgeSec: 12,
      oraclePriceUsd: undefined,
      pairPrice: undefined,
    };
    const missingCtx = makeGuardContext({
      market: noOracleMarket,
      livePrices: staleLive,
      action: 'borrow',
      amountInput: '10',
    });
    expect(resolveGuardMarketPricesUsd(missingCtx.ctx, missingCtx.market).prices).toBeNull();
    expect(evaluateUnsafeActionGuard(missingCtx.ctx, missingCtx.market)).not.toBeNull();
  });

  it('falls back to fresh indexer oracle prices when live snapshot is missing/stale', () => {
    const freshMarket = { ...DEMO_MARKETS[0]!, oracleAgeSec: 10 };
    const ctx = makeGuardContext({
      market: freshMarket,
      livePrices: null,
      action: 'borrow',
      amountInput: '1',
      record: {
        marketId: 0,
        marketName: freshMarket.name,
        colAmount: '100000000000',
        supAmount: '0',
        debtAmount: '0',
        healthFactor: 2,
        pendingWdCol: '0',
        pendingWdSup: '0',
      },
    });
    const resolved = resolveGuardMarketPricesUsd(ctx.ctx, ctx.market);
    expect(resolved.source).toBe('oracle');
    expect(resolved.prices).toEqual({ colPriceUsd: 5, loanPriceUsd: 1 });
    expect(evaluateUnsafeActionGuard(ctx.ctx, ctx.market)).toBeNull();
    expect(checkAmountAgainstAvailableBalance(ctx.ctx, ctx.market).insufficient).toBe(false);
  });

  it('validateActionPreSign rejects stale-price context for borrow and debt withdraw only', () => {
    const now = Math.floor(Date.now() / 1000);
    const base = {
      marketId: 0,
      amount: 10n,
      owner: `0:${'55'.repeat(32)}`,
      userPositionAddress: REAL_POSITION_ADDRESS,
      oracleDualProof: beginCell().endCell(),
      validUntil: now + 600,
      leafIdx: 1,
      nowSec: now,
      liveMode: true,
      market: {
        paused: false,
        haltedInsolvent: false,
        sunsetMode: false,
        securityGuards: null,
      },
    };
    expect(
      validateActionPreSign({ ...base, action: 'borrow', pricesFresh: false })
    ).toMatch(/price|stale/i);
    expect(
      validateActionPreSign({
        ...base,
        action: 'withdraw_col',
        hasDebt: true,
        priceGuardError: 'Prices are unavailable or stale',
      })
    ).toMatch(/stale|price/i);
    expect(
      validateActionPreSign({
        ...base,
        action: 'withdraw_col',
        hasDebt: false,
        pricesFresh: false,
      })
    ).toBeNull();
  });
});

describe('Audit 86r — H3 migration/landing proof freshness + guards + draft snapshots', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma');
  it('reuses validateOracleProofFreshness in landing + migration and landing guards/draft snapshots', () => {
    const main = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    const settings = fs.readFileSync(path.join(tmaRoot, 'src/app/settingsPanels.ts'), 'utf8');
    expect(main).toContain('validateOracleProofFreshness');
    expect(main).toContain('evaluateUnsafeActionGuard');
    expect(main).toContain('checkAmountAgainstAvailableBalance');
    expect(main).toContain('captureLandingDraftSnapshot');
    expect(main).toContain('landingDraftMatches');
    expect(main).toContain('refreshLandingWalletBalances');

    const mainMakeStart = main.indexOf('async function makeBuildParams');
    const mainMakeEnd = main.indexOf('function marketColDecimals', mainMakeStart);
    expect(main.slice(mainMakeStart, mainMakeEnd)).toContain('validateOracleProofFreshness');

    const mainMigStart = main.indexOf('async function handleBuildMigrationStep1');
    const mainMigEnd = main.indexOf('async function handleBuildMigrationStep2', mainMigStart);
    expect(main.slice(mainMigStart, mainMigEnd)).toContain('validateOracleProofFreshness');

    const migStart = settings.indexOf('export async function actionBuildMigrationStep1');
    const migEnd = settings.indexOf('export async function actionBuildMigrationStep2', migStart);
    expect(settings.slice(migStart, migEnd)).toContain('validateOracleProofFreshness');
  });
});

function makePrepareCtx(overrides: Record<string, unknown> = {}) {
  const market = DEMO_MARKETS[0]!;
  const now = Math.floor(Date.now() / 1000);
  const proof = {
    marketId: 0,
    epochId: '1',
    epochRootHex: 'aa'.repeat(32),
    colFeedId: 0,
    loanFeedId: 1,
    colPriceWad: '5000000000000000000',
    loanPriceWad: '1000000000000000000',
    sampleTs: now,
    dualProofBocBase64: '',
    dualProofCell: beginCell().endCell(),
  };
  const state: any = {
    mode: 'demo',
    selectedMarketId: 0,
    action: 'borrow',
    amountInput: '100',
    recipientInput: '',
    guardInput: '0',
    exitIsCol: true,
    claimIsCol: true,
    oneClickDepositCol: false,
    userPositionAddressInput: '',
    userJettonWalletAddressInput: '',
    wtonMasterInput: '',
    poolAddressInput: '',
    livePrices: null,
    account: null,
    walletBalances: null,
    ...overrides,
  };
  const ctx: any = {
    state,
    t: (key: string) => key,
    tr: (_ru: string, en: string) => en,
    sortedMarkets: () => [market],
    currentMarket: () => market,
    currentMetrics: (m: MarketTelemetry) => computeMarketMetrics(m),
    resolveActivePositionRecord: () => null,
    resolveSelectedPoolAddress: () => null,
    ownerRaw: () => `0:${'55'.repeat(32)}`,
    walletAddressRaw: () => `0:${'55'.repeat(32)}`,
    fetchOracleDualProof: async () => proof,
    nextOpId: () => 1n,
    currentNetworkId: () => -239,
    keystoreVault: null,
  };
  return { ctx: ctx as TradeViewContext, market, now };
}

describe('Audit 86r — M1 automatic slippage guards default when guardInput is 0/empty', () => {
  it('computes conservative automatic borrow/share guards from live pool totals', () => {
    const market = DEMO_MARKETS[0]!;
    const borrowGuard = computeAutoBorrowMaxDebtShares(100_000_000n, market);
    expect(borrowGuard).toBeGreaterThan(0n);
    // 2% buffer above exact expected debt shares.
    const exactShares = BigInt(market.bTotal) > 0n
      ? (100_000_000n * (BigInt(market.bShares!) + 1_000_000n) + (BigInt(market.bTotal) + 1n) - 1n) /
        (BigInt(market.bTotal) + 1n)
      : 0n;
    expect(borrowGuard).toBeGreaterThanOrEqual(exactShares);
    expect(borrowGuard).toBeLessThanOrEqual((exactShares * 103n) / 100n + 1n);
    const minOut = computeAutoShareWithdrawMinAssetsOut(50_000_000_000n, market, true);
    expect(minOut).toBeGreaterThan(0n);
    expect(minOut).toBeLessThan(50_000_000_000n);
  });

  it('prepareBuildParams applies auto guards for 0/empty input and preserves explicit overrides', async () => {
    const borrow = makePrepareCtx({ action: 'borrow', amountInput: '100', guardInput: '0' });
    const borrowPrepared = await prepareBuildParams(borrow.ctx, {
      market: borrow.market,
      opId: 1n,
      leafIdx: 1,
      validUntil: borrow.now + 600,
      preview: true,
    });
    expect(borrowPrepared.error).toBeUndefined();
    expect(borrowPrepared.params!.maxDebtShares).toBeGreaterThan(0n);

    const borrowExplicit = makePrepareCtx({
      action: 'borrow',
      amountInput: '100',
      guardInput: '123456',
    });
    const borrowExplicitPrepared = await prepareBuildParams(borrowExplicit.ctx, {
      market: borrowExplicit.market,
      opId: 2n,
      leafIdx: 1,
      validUntil: borrowExplicit.now + 600,
      preview: true,
    });
    expect(borrowExplicitPrepared.params!.maxDebtShares).toBe(123456n);

    const withdraw = makePrepareCtx({
      action: 'withdraw_col',
      amountInput: '10',
      guardInput: '',
    });
    const withdrawPrepared = await prepareBuildParams(withdraw.ctx, {
      market: withdraw.market,
      opId: 3n,
      leafIdx: 1,
      validUntil: withdraw.now + 600,
      preview: true,
    });
    expect(withdrawPrepared.error).toBeUndefined();
    expect(withdrawPrepared.params!.minAssetsOut).toBeGreaterThan(0n);

    const withdrawExplicit = makePrepareCtx({
      action: 'withdraw_col',
      amountInput: '10',
      guardInput: '0.5',
    });
    const withdrawExplicitPrepared = await prepareBuildParams(withdrawExplicit.ctx, {
      market: withdrawExplicit.market,
      opId: 4n,
      leafIdx: 1,
      validUntil: withdrawExplicit.now + 600,
      preview: true,
    });
    expect(withdrawExplicitPrepared.params!.minAssetsOut).toBe(500_000_000n);
  });

  it('migration Step 1 uses the automatic share-withdraw minAssetsOut guard', () => {
    const settings = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/settingsPanels.ts'),
      'utf8'
    );
    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const migStart = settings.indexOf('export async function actionBuildMigrationStep1');
    const migEnd = settings.indexOf('export async function actionBuildMigrationStep2', migStart);
    expect(settings.slice(migStart, migEnd)).toContain('computeAutoShareWithdrawMinAssetsOut');
    expect(settings.slice(migStart, migEnd)).not.toContain('minAssetsOut: 0n');
    const mainMigStart = main.indexOf('async function handleBuildMigrationStep1');
    const mainMigEnd = main.indexOf('async function handleBuildMigrationStep2', mainMigStart);
    expect(main.slice(mainMigStart, mainMigEnd)).toContain('computeAutoShareWithdrawMinAssetsOut');
    expect(main.slice(mainMigStart, mainMigEnd)).not.toContain('minAssetsOut: 0n');
  });
});

function makeSimulation(nowSec: number, overrides: Partial<StonFiSwapSimulation> = {}): StonFiSwapSimulation {
  return {
    offerToken: 'GRAM',
    askToken: 'USDT',
    offerAmount: 1,
    offerUnits: '1000000000',
    askAmount: 5,
    askUnits: '5000000',
    minAskAmount: 4.95,
    minAskUnits: '4950000',
    swapRate: 5,
    priceImpactPct: 0.1,
    feePct: 0.3,
    feeUnits: '1500',
    forwardGasNano: '100000000',
    estimatedGasTon: 0.2,
    routerAddress: 'EQBjM7B2PKa82IPKrUFbMFaKeQDFGTMRnrvY1TmptC7Kxz7B',
    routerMajorVersion: 2,
    routerMinorVersion: 1,
    ptonMasterAddress: 'EQBnGWMCf3-FZZq1W4IWcWiGAc3PHuZ0_H-7sad2oY00o83S',
    ptonVersion: '2.1',
    poolAddress: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c',
    slippagePct: 1,
    simulatedAtSec: nowSec,
    ...overrides,
  };
}

function makeSwapExecCtx(options: {
  balances: WalletTokenBalances | null;
  walletAddress?: string;
  mode?: 'mainnet' | 'testnet' | 'demo';
}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const state = createSwapViewState();
  state.offerInput = '1';
  state.simulation = makeSimulation(nowSec);
  const sendTransaction = jest.fn(async () => ({ boc: 'boc' }));
  let walletAddress = options.walletAddress ?? `0:${'55'.repeat(32)}`;
  let mode = options.mode ?? 'mainnet';
  const ctx: any = {
    state,
    lang: () => 'en',
    mode: () => mode,
    tr: (_ru: string, en: string) => en,
    livePrices: () => null,
    walletConnected: () => true,
    walletAddressRaw: () => walletAddress,
    walletMode: () => 'tonconnect',
    walletConnectedChain: () => '-239',
    walletSendTransaction: () => sendTransaction,
    walletBalances: () => options.balances,
    runKytScreenedAction: async (
      _actors: Array<string | null | undefined>,
      _label: string,
      action: () => Promise<unknown> | unknown
    ) => ({ allowed: true, result: await action() }),
    openWalletModal: jest.fn(),
    refreshWalletBalances: async () => undefined,
    applyDemoSwap: () => ({ ok: true }),
    currentNetworkId: () => -239,
    showToast: jest.fn(),
    rerender: jest.fn(),
    fetchPriceHistory: jest.fn(async () => null),
  };
  return {
    ctx: ctx as SwapViewContext,
    state,
    sendTransaction,
    setWalletAddress: (addr: string) => {
      walletAddress = addr;
    },
    setMode: (next: 'mainnet' | 'testnet' | 'demo') => {
      mode = next;
    },
  };
}

describe('Audit 86r — M2 swap spendable balance + async draft race', () => {
  afterEach(() => {
    clearSwapPostSendTimers();
    jest.restoreAllMocks();
  });

  it('rejects offers exceeding spendable balance (enforcing GRAM gas reserve) before build/send', async () => {
    const buildSpy = jest
      .spyOn(stonfiClient, 'buildStonFiSwapTx')
      .mockResolvedValue({ address: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c', amount: '1', payload: 'te6cc' });
    const nowSec = Math.floor(Date.now() / 1000);
    const { ctx, state, sendTransaction } = makeSwapExecCtx({
      balances: {
        address: `0:${'55'.repeat(32)}`,
        ton: 1,
        usdt: 0,
        tston: 0,
        source: 'tonapi',
        fetchedAtSec: nowSec,
      },
    });
    // 1 GRAM wallet - 0.5 GRAM gas reserve = 0.5 GRAM spendable; offer 1 GRAM.
    const res = await executeSwap(ctx);
    expect(res.ok).toBe(false);
    expect(res.blocked).toBe('balance');
    expect(buildSpy).not.toHaveBeenCalled();
    expect(sendTransaction).not.toHaveBeenCalled();
    expect(state.receipt?.kind).toBe('error');
  });

  it('re-verifies wallet address, mode and input draft after await buildStonFiSwapTx', async () => {
    let resolveBuild!: (tx: any) => void;
    const pending = new Promise((resolve) => {
      resolveBuild = resolve;
    });
    const buildSpy = jest.spyOn(stonfiClient, 'buildStonFiSwapTx').mockReturnValue(pending as any);
    const nowSec = Math.floor(Date.now() / 1000);
    // Input changed while buildStonFiSwapTx was in flight.
    {
      const { ctx, state, sendTransaction } = makeSwapExecCtx({
        balances: {
          address: `0:${'55'.repeat(32)}`,
          ton: 10,
          usdt: 0,
          tston: 0,
          source: 'tonapi',
          fetchedAtSec: nowSec,
        },
      });
      const task = executeSwap(ctx);
      for (let i = 0; i < 6; i += 1) await Promise.resolve();
      expect(buildSpy).toHaveBeenCalledTimes(1);
      state.offerInput = '2';
      resolveBuild({ address: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c', amount: '1', payload: 'te6cc' });
      const res = await task;
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('draft');
      expect(sendTransaction).not.toHaveBeenCalled();
      expect(state.offerInput).toBe('2');
    }
    // Wallet switched while buildStonFiSwapTx was in flight.
    let resolveBuild2!: (tx: any) => void;
    const pending2 = new Promise((resolve) => {
      resolveBuild2 = resolve;
    });
    buildSpy.mockReturnValueOnce(pending2 as any);
    {
      const { ctx, state, sendTransaction, setWalletAddress } = makeSwapExecCtx({
        balances: {
          address: `0:${'55'.repeat(32)}`,
          ton: 10,
          usdt: 0,
          tston: 0,
          source: 'tonapi',
          fetchedAtSec: nowSec,
        },
      });
      const task = executeSwap(ctx);
      for (let i = 0; i < 6; i += 1) await Promise.resolve();
      setWalletAddress(`0:${'66'.repeat(32)}`);
      resolveBuild2({ address: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c', amount: '1', payload: 'te6cc' });
      const res = await task;
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('draft');
      expect(sendTransaction).not.toHaveBeenCalled();
      expect(state.offerInput).toBe('1');
    }
  });

  it('clears offerInput/simulation only when the draft still matches the submitted swap', async () => {
    jest
      .spyOn(stonfiClient, 'buildStonFiSwapTx')
      .mockResolvedValue({ address: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c', amount: '1', payload: 'te6cc' });
    const nowSec = Math.floor(Date.now() / 1000);
    const { ctx, state, sendTransaction } = makeSwapExecCtx({
      balances: {
        address: `0:${'55'.repeat(32)}`,
        ton: 10,
        usdt: 0,
        tston: 0,
        source: 'tonapi',
        fetchedAtSec: nowSec,
      },
    });
    const res = await executeSwap(ctx);
    expect(res.ok).toBe(true);
    expect(sendTransaction).toHaveBeenCalledTimes(1);
    expect(state.offerInput).toBe('');
    expect(state.simulation).toBeNull();
  });
});

describe('Audit 86r — M6 fail-closed non-preview PQ builds + M7 jetton fetch failure', () => {
  it('buildTransaction requires a real signature for non-preview PQ actions and allows preview placeholder', () => {
    const owner = `0:${'55'.repeat(32)}`;
    const base = {
      marketId: 0,
      action: 'borrow' as const,
      opId: 5n,
      amount: 100n,
      owner,
      userPositionAddress: REAL_POSITION_ADDRESS,
    };
    expect(() => buildTransaction({ ...base, leafIdx: 3, validUntil: Math.floor(Date.now() / 1000) + 600 })).toThrow(
      /signature is required/i
    );
    const preview = buildTransaction({ ...base, preview: true });
    expect(preview.isPreview).toBe(true);
    expect(preview.signed).toBe(false);
    const sig = {
      counter: 1,
      chains: Array.from({ length: 136 }, () => new Uint8Array(32)),
      authPath: Array.from({ length: 12 }, () => new Uint8Array(32)),
    };
    const signed = buildTransaction({
      ...base,
      leafIdx: 3,
      validUntil: Math.floor(Date.now() / 1000) + 600,
      signature: sig,
    });
    expect(signed.signed).toBe(true);
    expect(signed.bocHex.length).toBeGreaterThan(20);
  });

  it('tracks TonAPI jetton lookup failure explicitly and does not treat it as real zero balance', async () => {
    clearLivePricesCache();
    const address = `0:${'b'.repeat(64)}`;
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      if (url.endsWith('/jettons')) {
        return { ok: false, status: 503, json: async () => ({}) };
      }
      if (url.includes('/v2/accounts/')) {
        return { ok: true, status: 200, json: async () => ({ balance: '4000000000' }) };
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;
    const balances = await fetchWalletTokenBalances(address, { fetchImpl, forceRefresh: true });
    expect(balances).not.toBeNull();
    expect(balances!.ton).toBe(4);
    expect(balances!.jettonsUnavailable).toBe(true);

    const ctx = makeGuardContext({
      action: 'supply',
      amountInput: '100',
      walletBalances: balances,
      record: null,
    });
    // Unknown jetton balance must not falsely block a valid supply.
    expect(checkAmountAgainstAvailableBalance(ctx.ctx, ctx.market).insufficient).toBe(false);
  });
});

describe('Audit 86r — H4 wallet switch clears drafts and rejects wrong-owner sends', () => {
  it('handleTonConnectSend refuses a signed draft owned by a different wallet', async () => {
    const ownerA = new Address(0, Buffer.from('55'.repeat(32), 'hex'));
    const ownerB = new Address(0, Buffer.from('66'.repeat(32), 'hex'));
    const guard = makeGuardContext({ action: 'borrow', amountInput: '1' });
    const sendTransaction = jest.fn(async () => ({ boc: 'boc' }));
    const ctx: any = guard.ctx as any;
    ctx.ownerRaw = () => ownerB.toRawString();
    ctx.walletAddressRaw = () => ownerB.toRawString();
    ctx.walletMode = 'tonconnect';
    ctx.walletSendTransaction = sendTransaction;
    ctx.runKytScreenedAction = async (_actors: any, _label: any, action: any) => ({
      allowed: true,
      result: await action(),
    });
    ctx.fetchAccount = async () => undefined;
    const market = guard.market;
    ctx.state.built = {
      action: 'borrow',
      actionLabel: 'Borrow',
      marketId: market.marketId,
      marketName: market.name,
      opcode: 0,
      opcodeHex: '0x0',
      subOp: null,
      subOpHex: null,
      opId: 1n,
      payloadCell: beginCell().endCell(),
      cell: beginCell().endCell(),
      payloadHash: new Uint8Array(32),
      payloadHashHex: '00'.repeat(32),
      bocHex: '00',
      bocBase64: '',
      attachedTonNano: 1_000_000n,
      attachedTon: '0.001',
      gasFloorNano: 1n,
      gasFloor: '0',
      requiresPqSignature: true,
      signed: true,
      isPreview: false,
      breakdown: [],
      pqMessage: {
        workchain: 0,
        contractAddr: new Uint8Array(32),
        contractAddrHex: '00'.repeat(32),
        networkId: -239,
        leafIdx: 1,
        validUntil: Math.floor(Date.now() / 1000) + 600,
        payloadHash: new Uint8Array(32),
        payloadHashHex: '00'.repeat(32),
      },
      owner: ownerA,
      recipient: ownerA,
      poolAddress: null,
      userPositionAddress: null,
      userJettonWalletAddress: null,
      wtonMasterAddress: null,
      oneClickDepositCol: false,
      oneClickWtonSubOp: null,
      destinationAddress: null,
      amount: 1n,
      shares: null,
      leafIdx: 1,
      validUntil: Math.floor(Date.now() / 1000) + 600,
      isCol: null,
      oracleProofPlaceholder: true,
    } as any;
    const actions = createTradeActions(guard.ctx);
    await actions.handleTonConnectSend();
    expect(sendTransaction).not.toHaveBeenCalled();
    expect(ctx.state.built).toBeNull();
    expect(ctx.state.signError).toMatch(/different wallet|другого кошелька/i);
  });

  it('landing handleTonConnect clears built/pending/errors and TON Connect send asserts built.owner', () => {
    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const connectStart = main.indexOf('async function handleTonConnect(): Promise<void>');
    const connectEnd = main.indexOf('function handleDisconnectWallet', connectStart);
    const connectFn = main.slice(connectStart, connectEnd);
    expect(connectFn).toContain('state.built = null;');
    expect(connectFn).toContain('state.buildError = null;');
    expect(connectFn).toContain('state.signError = null;');
    expect(connectFn).toContain('state.walletBalances = null;');
    const sendStart = main.indexOf('async function handleTonConnectSend');
    const sendEnd = main.indexOf('function bytesToHexLowerLocal', sendStart);
    const sendFn = main.slice(sendStart, sendEnd);
    expect(sendFn).toContain('built.owner.toRawString()');
    const trade = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/tradeView.ts'),
      'utf8'
    );
    expect(trade).toContain('built.owner.toRawString().toLowerCase() !== owner.toLowerCase()');
  });
});

describe('Audit 86r — M3/M4/M5/M8/M9/M10/L1 regression guards', () => {
  afterEach(() => {
    jest.useRealTimers();
    restoreTestNavigator();
  });

  it('M3 gates demo/local/custom landing modes behind dev mode', () => {
    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    expect(main).toContain('function canUseDevMode(): boolean');
    expect(main).toMatch(/\(mode === 'demo' \|\| mode === 'local' \|\| mode === 'custom'\)[\s\S]*!canUseDevMode\(\)/);
    expect(main).toContain('landingModeOptions');
    expect(main).toContain('landingSecurityModeOptions');
    expect(main).toContain('if (canUseDevMode())');
  });

  it('M4 auto-locks on idle, visibility hidden and network change; wipes passphrase buffers', () => {
    jest.useFakeTimers();
    let unlocked = true;
    const lock = jest.fn(() => {
      unlocked = false;
    });
    const controller = createKeystoreAutoLock({
      hasUnlocked: () => unlocked,
      lock,
      idleMs: 1000,
    });
    jest.advanceTimersByTime(999);
    expect(lock).not.toHaveBeenCalled();
    jest.advanceTimersByTime(1);
    expect(lock).toHaveBeenCalledTimes(1);
    controller.destroy();

    let unlocked2 = true;
    const lock2 = jest.fn(() => {
      unlocked2 = false;
    });
    const c2 = createKeystoreAutoLock({ hasUnlocked: () => unlocked2, lock: lock2, idleMs: 1000 });
    c2.handleVisibilityChange(true);
    expect(lock2).toHaveBeenCalledTimes(1);
    c2.destroy();

    let unlocked3 = true;
    const lock3 = jest.fn(() => {
      unlocked3 = false;
    });
    const c3 = createKeystoreAutoLock({ hasUnlocked: () => unlocked3, lock: lock3, idleMs: 1000 });
    c3.handleNetworkChange();
    expect(lock3).toHaveBeenCalledTimes(1);
    c3.destroy();

    const pq = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/pqKeystore.ts'), 'utf8');
    const importStart = pq.indexOf('export async function importAegisPqPassphraseKey');
    const deriveEnd = pq.indexOf('export async function encryptKeystore', importStart);
    expect(pq.slice(importStart, deriveEnd)).toContain('passwordBytes.fill(0)');
    expect(pq.slice(importStart, deriveEnd)).toContain('new Uint8Array(saltBuffer).fill(0)');
    expect(pq).toContain('aadBytes.fill(0)');
    expect(pq).toContain('plaintext.fill(0)');
  });

  it('M5 persists backup confirmation, blocks signing until confirmed, and confirms overwrite on restore', async () => {
    installLocks();
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    const ks = await makeKeystore(0x81);
    await saveAegisPqKeystoreToVaultLocked({
      vault,
      keystore: ks,
      expectedKeystore: null,
      backupConfirmed: false,
    });
    expect(vault.isBackupConfirmed(ks)).toBe(false);
    const message = {
      workchain: 0,
      contractAddr: new Uint8Array(32).fill(0x33),
      networkId: -239,
      validUntil: Math.floor(Date.now() / 1000) + 600,
      payloadHash: new Uint8Array(32).fill(0x44),
    };
    await expect(
      signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: ks,
        passphrase: PASS,
        slot: 0,
        message,
        wasm: fakeWasm(),
      })
    ).rejects.toBeInstanceOf(BackupConfirmationRequiredError);
    await setAegisPqKeystoreBackupConfirmedLocked({
      vault,
      keystore: ks,
      confirmed: true,
    });
    expect(vault.isBackupConfirmed(ks)).toBe(true);
    const signed = await signWithAegisPqKeystoreFromVault({
      vault,
      expectedKeystore: ks,
      passphrase: PASS,
      slot: 0,
      message,
      wasm: fakeWasm(),
    });
    expect(signed.reservation.leafIdx).toBe(0);

    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    expect(appMain).toContain('confirmOverwriteRestore');
    expect(appMain).toContain('Press “Restore key” again to confirm overwriting it.');
    const modal = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/pqKeyModal.ts'),
      'utf8'
    );
    expect(modal).toContain('pqKeyCreatePasswordConfirm');
    expect(modal).toContain('pqKeyCreatePasswordMismatch');
  });

  it('M8 opens and renders the migration drawer in production when an upgrade is available', () => {
    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    const openStart = appMain.indexOf('function openSettings(tab?: SettingsTab): void');
    const openEnd = appMain.indexOf('\nfunction closeSettings', openStart);
    const openFn = appMain.slice(openStart, openEnd);
    expect(openFn).toContain("tab === 'migration'");
    expect(openFn).toContain('hasUpgradeAvailable');
    const renderStart = appMain.indexOf('function render(): void');
    const renderEnd = appMain.indexOf('\nfunction ', renderStart + 1);
    const renderSrc = appMain.slice(renderStart, renderEnd);
    expect(renderSrc).toContain(
      'if (state.settingsOpen && canUseDevMode()) shell.append(buildSettingsDrawer());'
    );
    expect(renderSrc).toMatch(
      /else if \([\s\S]*state\.settingsTab === 'migration'[\s\S]*hasUpgradeAvailable/
    );
  });

  it('M9 skips destructive background refresh while PQ/recovery modal is open and queues it', async () => {
    const getHealth = jest.fn(async () => ({ status: 'ok' }));
    const getMarkets = jest.fn(async () => ({ markets: [], epochId: '1', epochTs: 1, epochRootHex: '0' }));
    const ctx: any = {
      state: {
        mode: 'mainnet',
        pqModalOpen: true,
        recoveryModalOpen: false,
        busy: null,
        client: { getHealth, getMarkets },
      },
      rerender: jest.fn(),
      walletAddressRaw: () => null,
    };
    await actionRefreshData(ctx);
    expect(getHealth).not.toHaveBeenCalled();
    expect(getMarkets).not.toHaveBeenCalled();
    expect(ctx.rerender).not.toHaveBeenCalled();

    ctx.state.pqModalOpen = false;
    ctx.state.recoveryModalOpen = true;
    await actionRefreshData(ctx);
    expect(getHealth).not.toHaveBeenCalled();

    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    expect(appMain).toContain('deferredModalRefreshPending');
    expect(appMain).toContain('backgroundRefreshDepth > 0');
    expect(appMain).toContain('flushDeferredModalRefresh');
    expect(appMain).toContain('state.pqModalOpen || state.recoveryModalOpen');
  });

  it('M10 app.html meta CSP matches enforced style-src self with no unsafe-inline', () => {
    const html = fs.readFileSync(path.resolve(__dirname, '../src/tma/app.html'), 'utf8');
    expect(html).toContain("style-src 'self';");
    expect(html).not.toContain("'unsafe-inline'");
    expect(html).not.toContain("'unsafe-eval'");
  });

  it('L1 restores focus to the swap pair trigger after option selection', () => {
    const swapView = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/swapView.ts'),
      'utf8'
    );
    expect(swapView).toContain('restoreSwapPairTriggerFocus');
    expect(swapView).toContain("getElementById('swapPairDropdownBtn')");
    expect(swapView).toContain('selectSwapPair(ctx, option, trigger)');
  });
});

describe('Audit 90r — frontend re-check regressions', () => {
  afterEach(() => {
    clearSwapPostSendTimers();
    jest.useRealTimers();
    jest.restoreAllMocks();
    restoreTestNavigator();
  });

  it('Finding 1: migration Step 1 draft snapshot compares Step 1 fields and re-checks after reconciliation', () => {
    const settings = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/settingsPanels.ts'),
      'utf8'
    );
    const migStart = settings.indexOf('export async function actionBuildMigrationStep1');
    const migEnd = settings.indexOf('export async function actionBuildMigrationStep2', migStart);
    const mig = settings.slice(migStart, migEnd);
    expect(mig).toContain('amount: state.migrationStep1Amount,');
    expect(mig).toContain('state.migrationStep1Asset === migrationDraftSnapshot.asset');
    expect(mig).toContain('state.migrationStep1Amount === migrationDraftSnapshot.amount');
    expect(mig).not.toContain('state.migrationStep2Asset === migrationDraftSnapshot.asset');
    expect(mig).not.toContain('state.migrationStep2Amount === migrationDraftSnapshot.amount');
    const reconcileIdx = mig.indexOf('await reconcileKeystoreForOnchainPosition(');
    expect(reconcileIdx).toBeGreaterThan(-1);
    const afterReconcile = mig.slice(reconcileIdx);
    const recheckIdx = afterReconcile.indexOf('if (!migrationDraftStillMatches())');
    const signIdx = afterReconcile.indexOf('signWithAegisPqKeystoreFromVault(');
    expect(recheckIdx).toBeGreaterThan(-1);
    expect(signIdx).toBeGreaterThan(recheckIdx);

    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const mainMigStart = main.indexOf('async function handleBuildMigrationStep1');
    const mainMigEnd = main.indexOf('async function handleBuildMigrationStep2', mainMigStart);
    const mainMig = main.slice(mainMigStart, mainMigEnd);
    const mainReconcileIdx = mainMig.indexOf('await reconcileKeystoreForOnchainPosition(');
    expect(mainReconcileIdx).toBeGreaterThan(-1);
    const mainAfterReconcile = mainMig.slice(mainReconcileIdx);
    const mainRecheckIdx = mainAfterReconcile.indexOf('if (!migrationDraftStillMatches())');
    const mainSignIdx = mainAfterReconcile.indexOf('signWithAegisPqKeystoreFromVault(');
    expect(mainRecheckIdx).toBeGreaterThan(-1);
    expect(mainSignIdx).toBeGreaterThan(mainRecheckIdx);
  });

  it('Finding 2: migration Step 1 minAssetsOut uses V1 position totals in settings and landing flows', () => {
    const settings = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/settingsPanels.ts'),
      'utf8'
    );
    const main = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/main.ts'), 'utf8');
    const slices = [
      settings.slice(
        settings.indexOf('export async function actionBuildMigrationStep1'),
        settings.indexOf('export async function actionBuildMigrationStep2')
      ),
      main.slice(
        main.indexOf('async function handleBuildMigrationStep1'),
        main.indexOf('async function handleBuildMigrationStep2')
      ),
    ];
    for (const mig of slices) {
      expect(mig).toContain('v1TotalAssets > 0n && v1TotalShares > 0n');
      expect(mig).toContain('computeAutoShareWithdrawMinAssetsOut');
      expect(mig).toContain('cTotal: v1TotalAssets.toString(), cShares: v1TotalShares.toString()');
      expect(mig).toContain('sTotal: v1TotalAssets.toString(), sShares: v1TotalShares.toString()');
      expect(mig).not.toMatch(/marketTelemetry\s*\?\s*computeAutoShareWithdrawMinAssetsOut/);
      const minStart = mig.indexOf('const migrationMinAssetsOut =');
      expect(minStart).toBeGreaterThan(-1);
      const minSlice = mig.slice(minStart, minStart + 500);
      expect(minSlice).toContain('v1TotalAssets');
      expect(minSlice).not.toContain('marketTelemetry');
    }
  });

  it('Finding 5: backup confirmation is stale-checked, rolls back failed writes, and fails closed on corrupt/mismatched records', async () => {
    installLocks();
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    const ks1 = await makeKeystore(0x91);
    const ks2 = await makeKeystore(0x92);

    // Legacy vault created before the flag existed: no record -> confirmed true.
    vault.saveKeystore(ks1);
    expect(vault.isBackupConfirmed(ks1)).toBe(true);

    await saveAegisPqKeystoreToVaultLocked({
      vault,
      keystore: ks1,
      expectedKeystore: ks1,
      backupConfirmed: false,
    });
    const rawRecord = storage.getItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY);
    expect(rawRecord).not.toBeNull();
    expect(JSON.parse(rawRecord!)).toMatchObject({ version: 1, confirmed: false });
    expect(vault.isBackupConfirmed(ks1)).toBe(false);

    storage.setItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY, '{not-json');
    expect(vault.isBackupConfirmed(ks1)).toBe(false);
    storage.setItem(
      AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY,
      JSON.stringify({
        version: 1,
        fingerprint_sha256: ks2.public.fingerprint_sha256,
        confirmed: true,
      })
    );
    expect(vault.isBackupConfirmed(ks1)).toBe(false);
    storage.setItem(
      AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY,
      JSON.stringify({
        version: 1,
        fingerprint_sha256: ks1.public.fingerprint_sha256,
        confirmed: true,
      })
    );
    expect(vault.isBackupConfirmed(ks1)).toBe(true);

    const unreadableVault = new AegisPqKeystoreVault(
      {
        getItem: () => {
          throw new Error('storage denied');
        },
        setItem: () => undefined,
        removeItem: () => undefined,
      },
      AEGIS_KEYSTORE_STORAGE_KEY
    );
    expect(unreadableVault.isBackupConfirmed(ks1)).toBe(false);

    const staleStorage = new MemoryStorage();
    const staleVault = new AegisPqKeystoreVault(staleStorage, AEGIS_KEYSTORE_STORAGE_KEY);
    await saveAegisPqKeystoreToVaultLocked({
      vault: staleVault,
      keystore: ks1,
      expectedKeystore: null,
      backupConfirmed: false,
    });
    await expect(
      setAegisPqKeystoreBackupConfirmedLocked({
        vault: staleVault,
        keystore: ks2,
        confirmed: true,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    expect(staleVault.isBackupConfirmed(ks1)).toBe(false);

    await saveAegisPqKeystoreToVaultLocked({
      vault: staleVault,
      keystore: ks2,
      expectedKeystore: ks1,
      allowReplace: true,
      backupConfirmed: false,
    });
    await expect(
      setAegisPqKeystoreBackupConfirmedLocked({
        vault: staleVault,
        keystore: ks1,
        confirmed: true,
      })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    expect(staleVault.isBackupConfirmed(ks2)).toBe(false);

    class FailingConfirmStorage extends MemoryStorage {
      failConfirmWrites = false;
      setItem(key: string, value: string): void {
        if (this.failConfirmWrites && key === AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY) {
          throw new Error('quota exceeded');
        }
        super.setItem(key, value);
      }
    }
    const failStorage = new FailingConfirmStorage();
    const failVault = new AegisPqKeystoreVault(failStorage, AEGIS_KEYSTORE_STORAGE_KEY);
    failStorage.failConfirmWrites = true;
    await expect(
      saveAegisPqKeystoreToVaultLocked({
        vault: failVault,
        keystore: ks1,
        expectedKeystore: null,
        backupConfirmed: false,
      })
    ).rejects.toThrow('quota exceeded');
    expect(failStorage.getItem(AEGIS_KEYSTORE_STORAGE_KEY)).toBeNull();
    expect(failStorage.getItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY)).toBeNull();

    failStorage.failConfirmWrites = false;
    await saveAegisPqKeystoreToVaultLocked({
      vault: failVault,
      keystore: ks1,
      expectedKeystore: null,
      backupConfirmed: false,
    });
    const rawBefore = failStorage.getItem(AEGIS_KEYSTORE_STORAGE_KEY);
    failStorage.failConfirmWrites = true;
    await expect(
      saveAegisPqKeystoreToVaultLocked({
        vault: failVault,
        keystore: ks1,
        expectedKeystore: ks1,
        backupConfirmed: true,
      })
    ).rejects.toThrow('quota exceeded');
    expect(failStorage.getItem(AEGIS_KEYSTORE_STORAGE_KEY)).toBe(rawBefore);
    expect(failVault.isBackupConfirmed(ks1)).toBe(false);
  });

  it('Finding 6: auto-lock retries persistently every 500ms while busy from lockNow and idle expiry', () => {
    jest.useFakeTimers();
    let unlocked = true;
    let busy = true;
    const lock = jest.fn(() => {
      unlocked = false;
    });
    const controller = createKeystoreAutoLock({
      hasUnlocked: () => unlocked,
      lock,
      isBusy: () => busy,
      idleMs: 10_000,
    });
    controller.lockNow();
    expect(lock).not.toHaveBeenCalled();
    jest.advanceTimersByTime(1200);
    expect(lock).not.toHaveBeenCalled();
    busy = false;
    jest.advanceTimersByTime(500);
    expect(lock).toHaveBeenCalledTimes(1);
    controller.destroy();

    unlocked = true;
    busy = true;
    lock.mockClear();
    const idleController = createKeystoreAutoLock({
      hasUnlocked: () => unlocked,
      lock,
      isBusy: () => busy,
      idleMs: 1000,
    });
    jest.advanceTimersByTime(1000);
    expect(lock).not.toHaveBeenCalled();
    jest.advanceTimersByTime(1500);
    expect(lock).not.toHaveBeenCalled();
    busy = false;
    jest.advanceTimersByTime(500);
    expect(lock).toHaveBeenCalledTimes(1);
    idleController.destroy();

    unlocked = true;
    busy = true;
    lock.mockClear();
    const destroyedController = createKeystoreAutoLock({
      hasUnlocked: () => unlocked,
      lock,
      isBusy: () => busy,
      idleMs: 10_000,
    });
    destroyedController.lockNow();
    destroyedController.destroy();
    busy = false;
    jest.advanceTimersByTime(2000);
    expect(lock).not.toHaveBeenCalled();
  });

  it('Finding 9: background renders are tagged and flush at depth zero without suppressing user modal renders', () => {
    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    expect(appMain).toContain('function renderFromBackgroundRefresh(): void');
    expect(appMain).toContain('backgroundRenderActive = true');
    expect(appMain).toContain('settingsCtx(renderFromBackgroundRefresh)');
    expect(appMain).toContain('deferredBackgroundRenderPending');
    expect(appMain).toContain('flushDeferredBackgroundRender');
    const renderStart = appMain.indexOf('function render(): void {');
    expect(renderStart).toBeGreaterThan(-1);
    const renderSlice = appMain.slice(renderStart, renderStart + 900);
    expect(renderSlice).toContain('backgroundRenderActive');
    expect(renderSlice).toContain('state.pqModalOpen || state.recoveryModalOpen');
    expect(renderSlice).not.toMatch(/if \(\s*backgroundRefreshDepth > 0/);
    expect(appMain).toMatch(
      /backgroundRefreshDepth -= 1;[\s\S]{0,220}if \(backgroundRefreshDepth === 0\) flushDeferredBackgroundRender\(\);/
    );
  });

  it('Finding 10: missing optional STON balance is 0 when jettons are available and only unknown when lookup failed', async () => {
    const buildSpy = jest
      .spyOn(stonfiClient, 'buildStonFiSwapTx')
      .mockResolvedValue({
        address: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c',
        amount: '1',
        payload: 'te6cc',
      });
    const nowSec = Math.floor(Date.now() / 1000);
    const baseBalances: WalletTokenBalances = {
      address: `0:${'55'.repeat(32)}`,
      ton: 10,
      usdt: 10,
      tston: 0,
      source: 'tonapi',
      fetchedAtSec: nowSec,
    };

    const known = makeSwapExecCtx({ balances: baseBalances });
    known.state.offerToken = 'STON';
    known.state.askToken = 'USDT';
    known.state.offerInput = '1';
    known.state.simulation = makeSimulation(nowSec, {
      offerToken: 'STON',
      askToken: 'USDT',
      offerAmount: 1,
    });
    const blocked = await executeSwap(known.ctx);
    expect(blocked.ok).toBe(false);
    expect(blocked.blocked).toBe('balance');
    expect(buildSpy).not.toHaveBeenCalled();
    expect(known.sendTransaction).not.toHaveBeenCalled();

    const unknown = makeSwapExecCtx({
      balances: { ...baseBalances, jettonsUnavailable: true },
    });
    unknown.state.offerToken = 'STON';
    unknown.state.askToken = 'USDT';
    unknown.state.offerInput = '1';
    unknown.state.simulation = makeSimulation(nowSec, {
      offerToken: 'STON',
      askToken: 'USDT',
      offerAmount: 1,
    });
    const sent = await executeSwap(unknown.ctx);
    expect(sent.ok).toBe(true);
    expect(buildSpy).toHaveBeenCalledTimes(1);
    expect(unknown.sendTransaction).toHaveBeenCalledTimes(1);
  });

  it('Finding 11: monotonic candidate slot validation enforces bitmap window rules', async () => {
    const ks = await makeKeystore(0x93, 10);
    const withSlot = (slot0: { next_leaf: number; bitmap: string }): AegisPqKeystoreV1 => ({
      ...ks,
      public: {
        ...ks.public,
        slots: ks.public.slots.map((slot, idx) =>
          idx === 0 ? { ...slot, ...slot0 } : slot
        ),
      },
    });
    // next_leaf > 0 requires bit 0 to be set.
    expect(() =>
      assertAegisPqPublicStateMonotonic(
        ks.public,
        withSlot({ next_leaf: 1, bitmap: '0x0000000000000000' }).public
      )
    ).toThrow(StaleKeystoreError);
    // No bits may be set at or above min(next_leaf, 64).
    expect(() =>
      assertAegisPqPublicStateMonotonic(
        ks.public,
        withSlot({ next_leaf: 2, bitmap: '0x0000000000000005' }).public
      )
    ).toThrow(StaleKeystoreError);
    expect(() =>
      assertAegisPqPublicStateMonotonic(
        ks.public,
        withSlot({ next_leaf: 1, bitmap: '0x0000000000000001' }).public
      )
    ).not.toThrow();
    expect(() =>
      assertAegisPqPublicStateMonotonic(
        ks.public,
        withSlot({ next_leaf: 3, bitmap: '0x0000000000000003' }).public
      )
    ).not.toThrow();
    expect(() =>
      assertAegisPqPublicStateMonotonic(
        ks.public,
        withSlot({ next_leaf: 64, bitmap: '0xfffffffffffffffe' }).public
      )
    ).toThrow(StaleKeystoreError);
    expect(() =>
      assertAegisPqPublicStateMonotonic(
        ks.public,
        withSlot({ next_leaf: 64, bitmap: '0xffffffffffffffff' }).public
      )
    ).not.toThrow();
  });

  it('Finding 12: clearAegisPqKeystoreVaultLocked CAS-verifies expected snapshot and replace wiring passes it', async () => {
    installLocks();
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    const ks1 = await makeKeystore(0x94);
    const ks2 = await makeKeystore(0x95);
    await saveAegisPqKeystoreToVaultLocked({
      vault,
      keystore: ks1,
      expectedKeystore: null,
      backupConfirmed: false,
    });
    await expect(
      clearAegisPqKeystoreVaultLocked({ vault, expectedKeystore: null })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    await expect(
      clearAegisPqKeystoreVaultLocked({ vault, expectedKeystore: ks2 })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    expect(vault.loadKeystore()!.public.root_hex).toBe(ks1.public.root_hex);

    await saveAegisPqKeystoreToVaultLocked({
      vault,
      keystore: ks2,
      expectedKeystore: ks1,
      allowReplace: true,
      backupConfirmed: false,
    });
    await expect(
      clearAegisPqKeystoreVaultLocked({ vault, expectedKeystore: ks1 })
    ).rejects.toBeInstanceOf(StaleKeystoreError);
    expect(vault.loadKeystore()!.public.root_hex).toBe(ks2.public.root_hex);

    await clearAegisPqKeystoreVaultLocked({ vault, expectedKeystore: ks2 });
    expect(vault.loadKeystore()).toBeNull();
    expect(storage.getItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY)).toBeNull();

    const appMain = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/appMain.ts'),
      'utf8'
    );
    const replaceStart = appMain.indexOf('async function handlePqReplace');
    const replaceEnd = appMain.indexOf('async function handlePqActivateMarket', replaceStart);
    const replaceSlice = appMain.slice(replaceStart, replaceEnd);
    expect(replaceSlice).toContain('expectedKeystore');
    expect(replaceSlice).toContain('clearAegisPqKeystoreVaultLocked');
  });

  it('Finding 13: actionExportKeystore persists backup confirmation for the exported key', async () => {
    installLocks();
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    const ks = await makeKeystore(0x96);
    await saveAegisPqKeystoreToVaultLocked({
      vault,
      keystore: ks,
      expectedKeystore: null,
      backupConfirmed: false,
    });
    expect(vault.isBackupConfirmed(ks)).toBe(false);
    const state: any = {
      unlockedKeystore: ks,
      ksStatus: '',
      ksStatusKind: '',
      keystoreExportText: '',
      busy: null,
    };
    const ctx: any = {
      state,
      keystoreVault: vault,
      t: (key: string) => key,
      tr: (_ru: string, en: string) => en,
      rerender: jest.fn(),
      syncLeafTrackerFromKeystore: jest.fn(),
      showToast: jest.fn(),
    };
    await actionExportKeystore(ctx, PASS);
    expect(state.ksStatusKind).toBe('ok');
    expect(state.keystoreExportText.length).toBeGreaterThan(20);
    expect(vault.isBackupConfirmed(ks)).toBe(true);
    expect(vault.loadKeystore()!.public.slots[0].next_leaf).toBe(0);
  });
});

describe('UX fixes: Testnet badges, centered Quantum Key modal flow & receipt polish', () => {
  class MiniEl {
    tag: string;
    className = '';
    id = '';
    textContent = '';
    type = '';
    disabled = false;
    hidden = false;
    title = '';
    value = '';
    placeholder = '';
    checked = false;
    children: MiniEl[] = [];
    attrs = new Map<string, string>();
    dataset: Record<string, string> = {};
    listeners = new Map<string, Array<(...args: any[]) => void>>();
    constructor(tag: string) {
      this.tag = tag;
    }
    setAttribute(name: string, val: string) {
      this.attrs.set(name, String(val));
    }
    getAttribute(name: string) {
      return this.attrs.get(name) ?? null;
    }
    append(...nodes: Array<MiniEl | string | { text: string }>) {
      for (const n of nodes) {
        if (typeof n === 'string') {
          const t = new MiniEl('#text');
          t.textContent = n;
          this.children.push(t);
        } else if (n && 'tag' in n) {
          this.children.push(n);
        } else if (n && 'text' in n) {
          const t = new MiniEl('#text');
          t.textContent = n.text;
          this.children.push(t);
        }
      }
    }
    replaceChildren(...nodes: Array<MiniEl | string>) {
      this.children = [];
      this.append(...nodes);
    }
    addEventListener(type: string, fn: (...args: any[]) => void) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    click() {
      for (const fn of this.listeners.get('click') ?? []) fn({ stopPropagation() {}, preventDefault() {} });
    }
    classList = {
      add: (c: string) => {
        if (!this.className.split(/\s+/).includes(c)) this.className = `${this.className} ${c}`.trim();
      },
      remove: (c: string) => {
        this.className = this.className
          .split(/\s+/)
          .filter((x) => x && x !== c)
          .join(' ');
      },
      contains: (c: string) => this.className.split(/\s+/).includes(c),
    };
  }

  function findById(node: MiniEl, id: string): MiniEl | null {
    if (node.id === id) return node;
    for (const child of node.children) {
      const hit = findById(child, id);
      if (hit) return hit;
    }
    return null;
  }

  function textOf(node: MiniEl | null): string {
    if (!node) return '';
    return [node.textContent, ...node.children.map((c) => textOf(c))].filter(Boolean).join(' ');
  }

  function installMiniDocument(): () => void {
    const prev = (globalThis as any).document;
    (globalThis as any).document = {
      createElement: (tag: string) => new MiniEl(tag),
      createElementNS: (_ns: string, tag: string) => new MiniEl(tag),
      createTextNode: (text: string) => {
        const n = new MiniEl('#text');
        n.textContent = text;
        return n;
      },
      getElementById: () => null,
    };
    return () => {
      if (prev === undefined) delete (globalThis as any).document;
      else (globalThis as any).document = prev;
    };
  }

  function makeUiCtx(overrides: Partial<TradeViewContext> = {}, stateOverrides: Record<string, any> = {}): TradeViewContext {
    const market = DEMO_MARKETS[0]!;
    return {
      state: {
        lang: 'en',
        mode: 'demo',
        selectedMarketId: 0,
        action: 'borrow',
        amountInput: '',
        guardInput: '0',
        recipientInput: '',
        userPositionAddressInput: '',
        userJettonWalletAddressInput: '',
        wtonMasterInput: '',
        oneClickDepositCol: false,
        exitIsCol: true,
        claimIsCol: true,
        selectedSlot: 0,
        terminalMoreOpen: false,
        inlinePqPrompt: false,
        openPanels: new Set<string>(),
        busy: null,
        built: null,
        buildError: null,
        signError: null,
        hasStoredKeystore: false,
        unlockedKeystore: null,
        unlockedPassphrase: '',
        ksStatus: '',
        ksStatusKind: 'info',
        lastSign: null,
        account: null,
        pairDropdownOpen: false,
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
        kytScreening: null,
        livePrices: null,
        livePriceHistory: {},
        realPoolHistory: {},
        sessionFlowsUsd: {},
        sessionTxHistory: [],
        lastTxSent: false,
        pendingTradeTx: null,
        localTestApplied: false,
        irmUtilPct: null,
        localLedger: { ton: 0, usdt: 0, tston: 0, ston: 0, positions: {} },
        walletBalances: null,
        devModeUnlocked: true,
        ...stateOverrides,
      } as any,
      t: (k: string) => k,
      tr: (_ru: string, en: string) => en,
      sortedMarkets: () => DEMO_MARKETS,
      currentMarket: () => market,
      currentMetrics: () => ({
        tvlUsd: 1_000_000,
        borrowedUsd: 200_000,
        supplyAprPct: 3.5,
        borrowAprPct: 5.4,
        utilizationPct: 50,
        maxLtvPct: 77,
        colPriceUsd: 0.74,
        loanPriceUsd: 1.0,
        oracleColPriceUsd: 0.74,
        oracleLoanPriceUsd: 1.0,
        oracleAgeSec: 10,
        freshness: 'fresh',
      } as any),
      resolveActivePositionRecord: () => null,
      resolveSelectedPoolAddress: () => null,
      ownerRaw: () => null,
      fetchOracleDualProof: async () => {
        throw new Error('unused');
      },
      currentNetworkId: () => -3,
      hasLiveStoredKeystore: () => false,
      copyText: async () => true,
      showToast: jest.fn(),
      rerender: jest.fn(),
      invalidateDraft: jest.fn(),
      actionDisplayLabel: (a) => a,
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
      primaryActionLabel: () => 'Borrow 145.655 USDT',
      buildPostTradeHfDelta: () => '—',
      onOpenSettings: jest.fn(),
      onOpenPqModal: jest.fn(),
      keystoreVault: null,
      runKytScreenedAction: async (_a, _l, fn) => ({ allowed: true, result: await fn() } as any),
      fetchAccount: async () => undefined,
      nextOpId: () => 1n,
      syncLeafTrackerFromKeystore: jest.fn(),
      reconcileKeystoreFromVault: () => null,
      setPendingFocus: jest.fn(),
      openWalletModal: jest.fn(),
      createEncryptedKeystore: async () => undefined,
      unlockKeystore: async () => undefined,
      walletAddressRaw: () => null,
      walletMode: null,
      walletSendTransaction: null,
      isTestWallet: () => false,
      isLocalLoopback: () => false,
      isLocalTestMode: () => false,
      applyLocalTestAction: () => ({ applied: false, reason: 'stub' } as any),
      refreshWalletAfterSend: async () => undefined,
      onChartPopoverToggle: jest.fn(),
      onChartLineStyleSelect: jest.fn(),
      onChartOptionToggle: jest.fn(),
      onChartResetView: jest.fn(),
      ...overrides,
    };
  }

  it('fillTradePreview shows clickable #tradePqStatusCard only for PQ-gated actions', () => {
    const restore = installMiniDocument();
    try {
      const market = DEMO_MARKETS[0]!;
      const onOpenPqModal = jest.fn();

      const borrowHost = new MiniEl('div');
      fillTradePreview(makeUiCtx({ onOpenPqModal }, { action: 'borrow' }), borrowHost as any, market);
      const borrowPq = findById(borrowHost, 'tradePqStatusCard');
      expect(borrowPq).not.toBeNull();
      expect(textOf(borrowPq)).toContain('Quantum Key');
      expect(textOf(borrowPq)).toContain('Required · Set up');
      borrowPq!.click();
      expect(onOpenPqModal).toHaveBeenCalledTimes(1);

      const withdrawHost = new MiniEl('div');
      fillTradePreview(
        makeUiCtx({ hasLiveStoredKeystore: () => true }, { action: 'withdraw_col' }),
        withdrawHost as any,
        market
      );
      expect(textOf(findById(withdrawHost, 'tradePqStatusCard'))).toContain('Locked · Unlock');

      const unlockedHost = new MiniEl('div');
      fillTradePreview(
        makeUiCtx(
          {},
          {
            action: 'borrow',
            unlockedKeystore: {
              public: {
                slot_capacity: 1024,
                slots: [
                  { capacity: 1024, next_leaf: 1 },
                  { capacity: 1024, next_leaf: 0 },
                  { capacity: 1024, next_leaf: 0 },
                  { capacity: 1024, next_leaf: 0 },
                ],
              },
            },
          }
        ),
        unlockedHost as any,
        market
      );
      expect(textOf(findById(unlockedHost, 'tradePqStatusCard'))).toContain('Ready · 4,095 left');

      for (const nonPq of ['supply', 'deposit_col'] as const) {
        const host = new MiniEl('div');
        fillTradePreview(makeUiCtx({}, { action: nonPq }), host as any, market);
        expect(findById(host, 'tradePqStatusCard')).toBeNull();
      }
    } finally {
      restore();
    }
  });

  it('buildTxReceiptCard shows Quantum Key leaf verification row for signed PQ operations', () => {
    const restore = installMiniDocument();
    try {
      const market = DEMO_MARKETS[0]!;
      const card = buildTxReceiptCard(
        makeUiCtx(
          {},
          {
            action: 'borrow',
            amountInput: '10',
            built: {
              action: 'borrow',
              marketId: 0,
              attachedTon: '0.4',
              requiresPqSignature: true,
              signed: true,
              pqMessage: { leafIdx: 0 },
            },
            lastSign: { leafIdx: 0 },
          }
        ),
        market
      ) as unknown as MiniEl;
      expect(card).not.toBeNull();
      expect(textOf(card)).toContain('Quantum Key');
      expect(textOf(card)).toContain('Verified · leaf #0');
    } finally {
      restore();
    }
  });

  it('buildTerminalBuilderCard hides stale Enter-an-amount hint when amount is set or inlinePqPrompt is open', () => {
    const restore = installMiniDocument();
    try {
      const emptyCard = buildTerminalBuilderCard(makeUiCtx({}, { action: 'borrow', amountInput: '' })) as unknown as MiniEl;
      const emptyStatus = findById(emptyCard, 'orderStatusLine');
      expect(emptyStatus!.hidden).toBe(false);
      expect(textOf(emptyStatus)).toContain('Enter an amount and press the action button.');

      const filledPqCard = buildTerminalBuilderCard(
        makeUiCtx({}, { action: 'borrow', amountInput: '50' })
      ) as unknown as MiniEl;
      const filledPqStatus = findById(filledPqCard, 'orderStatusLine');
      expect(filledPqStatus!.hidden).toBe(false);
      expect(textOf(filledPqStatus)).not.toContain('Enter an amount');
      expect(textOf(filledPqStatus)).toContain('Quantum Key');

      const filledSupplyCard = buildTerminalBuilderCard(
        makeUiCtx({}, { action: 'supply', amountInput: '50' })
      ) as unknown as MiniEl;
      const filledSupplyStatus = findById(filledSupplyCard, 'orderStatusLine');
      expect(filledSupplyStatus!.hidden).toBe(true);
      expect(textOf(filledSupplyStatus)).toBe('');

      const promptCard = buildTerminalBuilderCard(
        makeUiCtx({}, { action: 'borrow', amountInput: '50', inlinePqPrompt: true })
      ) as unknown as MiniEl;
      const promptStatus = findById(promptCard, 'orderStatusLine');
      expect(promptStatus!.hidden).toBe(true);
      expect(textOf(promptStatus)).toBe('');
    } finally {
      restore();
    }
  });

  it('onRequestPqAuth intercepts missing keystore without enabling inlinePqPrompt or calling finishPrimaryAction', async () => {
    const onRequestPqAuth = jest.fn(() => true);
    const walletSendTransaction = jest.fn();
    const pos = {
      marketId: 0,
      isSunset: false,
      positionAddress: '0:' + '22'.repeat(32),
      colAmount: '2000000000000',
      supAmount: '0',
      debtAmount: '0',
      pendingWdCol: '0',
      pendingWdSup: '0',
      pqInitialized: true,
    };
    const ctx = makeUiCtx(
      {
        onRequestPqAuth,
        walletAddressRaw: () => '0:' + '11'.repeat(32),
        walletMode: 'tonconnect',
        walletSendTransaction,
        resolveActivePositionRecord: () => pos as any,
      } as any,
      {
        action: 'borrow',
        amountInput: '10',
        inlinePqPrompt: false,
        unlockedKeystore: null,
        unlockedPassphrase: '',
        livePrices: {
          fetchedAtSec: Math.floor(Date.now() / 1000),
          TON: { priceUsd: 0.74, source: 'tonapi' },
          USDT: { priceUsd: 1.0, source: 'tonapi' },
        },
        account: { address: '0:' + '11'.repeat(32), positions: [pos] },
      }
    );
    const actions = createTradeActions(ctx);
    await actions.handlePrimaryAction();
    expect(onRequestPqAuth).toHaveBeenCalledTimes(1);
    expect(ctx.state.inlinePqPrompt).toBe(false);
    expect(walletSendTransaction).not.toHaveBeenCalled();
  });

  it('preserves Testnet badges, backup-chained PQ resume, CSP hygiene, and CSS invariants', () => {
    const tmaRoot = path.resolve(__dirname, '../src/tma');
    const mainSrc = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
    const appMainSrc = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
    const tradeSrc = fs.readFileSync(path.join(tmaRoot, 'src/app/tradeView.ts'), 'utf8');

    expect(mainSrc).toContain("netBadge.id = 'heroTestnetBadge'");
    expect(mainSrc).toContain("const displayMarket = displayPairLabel(market.colSymbol, market.loanSymbol);");
    expect(appMainSrc).toContain("netPill.id = 'topbarNetworkBadge'");
    expect(appMainSrc).toContain('pendingPqActionResume: boolean;');
    expect(appMainSrc).toContain('scrollIntoView');
    expect(appMainSrc).toContain('state.pqModalOpen || state.recoveryModalOpen');
    expect(tradeSrc).toContain('const displayMarket = displayPairLabel(market.colSymbol, market.loanSymbol);');

    const closeRecStart = appMainSrc.indexOf('function closeRecoveryModal');
    const closeRecEnd = appMainSrc.indexOf('\nfunction downloadRecoveryKeystoreFile', closeRecStart);
    const closeRecSlice = appMainSrc.slice(closeRecStart, closeRecEnd);
    const persistIdx = closeRecSlice.indexOf('setAegisPqKeystoreBackupConfirmedLocked');
    const resumeIdx = closeRecSlice.indexOf('resumeIfReady()', persistIdx);
    expect(persistIdx).toBeGreaterThan(-1);
    expect(resumeIdx).toBeGreaterThan(persistIdx);

    const bannedPatterns = [
      /innerHTML/i,
      /outerHTML/i,
      /insertAdjacentHTML/i,
      /eval\s*\(/,
      /new\s+Function/i,
      /\.style\s*\./,
    ];
    for (const rel of ['src/main.ts', 'src/appMain.ts', 'src/app/tradeView.ts']) {
      const content = fs.readFileSync(path.join(tmaRoot, rel), 'utf8');
      for (const re of bannedPatterns) {
        expect({ rel, re: String(re), hit: re.test(content) }).toEqual({
          rel,
          re: String(re),
          hit: false,
        });
      }
    }

    for (const cssRel of ['src/app.css', 'src/styles.css']) {
      const css = fs.readFileSync(path.join(tmaRoot, cssRel), 'utf8');
      let depth = 0;
      let minDepth = 0;
      for (const ch of css) {
        if (ch === '{') depth += 1;
        else if (ch === '}') {
          depth -= 1;
          if (depth < minDepth) minDepth = depth;
        }
      }
      expect(minDepth).toBe(0);
      expect(depth).toBe(0);
      const zIndexes = [...css.matchAll(/z-index:\s*(\d+)/g)].map((m) => Number(m[1]));
      if (zIndexes.length > 0) expect(Math.max(...zIndexes)).toBeLessThanOrEqual(300);
      if (cssRel === 'src/app.css') {
        const toastZ = /\.toast-pill\s*\{[^}]*z-index:\s*(\d+)/.exec(css);
        expect(Number(toastZ?.[1])).toBe(300);
      }
    }
  });

  it('uses non-extractable PBKDF2 CryptoKey credentials without storing plaintext unlockedPassphrase', async () => {
    installLocks();
    try {
      const passKey = await importAegisPqPassphraseKey(PASS);
      expect(isPqPassphraseKey(passKey)).toBe(true);
      expect(passKey.extractable).toBe(false);
      expect(passKey.algorithm.name).toBe('PBKDF2');

      const fakeExtractableKey = {
        type: 'secret',
        extractable: true,
        algorithm: { name: 'PBKDF2' },
        usages: ['deriveKey'],
      } as unknown as CryptoKey;
      const extractableAesKey = await globalThis.crypto.subtle.importKey(
        'raw',
        new Uint8Array(32).fill(0x77),
        'AES-GCM',
        true,
        ['encrypt']
      );
      expect(isPqPassphraseKey(fakeExtractableKey)).toBe(false);
      expect(isPqPassphraseKey(extractableAesKey)).toBe(false);

      const masterSeed = new Uint8Array(32).fill(0x31);
      const pkSeed = new Uint8Array(32).fill(0x42);
      const ks = await createAegisPqKeystore({
        masterSeed,
        pkSeed,
        height: 12,
        passphrase: passKey,
        wasm: fakeWasm(),
      });
      const decrypted = await decryptAegisPqKeystore(ks, passKey);
      expect(decrypted.masterSeedHex).toBe('31'.repeat(32));
      decrypted.masterSeed.fill(0);

      const reenc = await reencryptAegisPqKeystore(ks, passKey);
      expect(reenc.crypto.salt_hex).not.toBe(ks.crypto.salt_hex);
      expect(reenc.crypto.iv_hex).not.toBe(ks.crypto.iv_hex);
      expect(reenc.public.root_hex).toBe(ks.public.root_hex);

      const storage = new MemoryStorage();
      const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
      await saveAegisPqKeystoreToVaultLocked({
        vault,
        keystore: ks,
        expectedKeystore: null,
        backupConfirmed: true,
      });

      const signed = await signWithAegisPqKeystoreFromVault({
        vault,
        expectedKeystore: ks,
        passphrase: passKey,
        slot: 0,
        msgHash: new Uint8Array(32).fill(0x55),
        validUntil: Math.floor(Date.now() / 1000) + 600,
        wasm: fakeWasm(),
      });
      expect(signed.reservation.leafIdx).toBe(0);

      const onchainAhead: OnchainPqStateResult = {
        initialized: true,
        xmssRootHex: ks.public.root_hex,
        xmssHeight: 12,
        networkId: -3,
        slots: [
          { slot: 0, nextLeaf: 5, bitmap: '0x000000000000001f' },
          { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
        ],
      };
      const reconciled = await reconcileAegisPqKeystoreWithOnchainStateFromVault({
        vault,
        expectedKeystore: signed.keystore,
        passphrase: passKey,
        onchainState: onchainAhead,
      });
      expect(reconciled.updated).toBe(true);
      expect(reconciled.keystore.public.slots[0]?.next_leaf).toBe(5);

      await expect(
        decryptAegisPqKeystore(reconciled.keystore, fakeExtractableKey)
      ).rejects.toThrow(/non-extractable/i);
      await expect(
        decryptAegisPqKeystore(reconciled.keystore, extractableAesKey)
      ).rejects.toThrow(/non-extractable/i);

      // Verify actionUnlockKeystore and actionCreateEncryptedKeystore keep unlockedPassphrase empty.
      const state: any = {
        mode: 'demo',
        hasStoredKeystore: true,
        unlockedKeystore: null,
        unlockedPassphrase: 'legacy-should-be-cleared',
        unlockedPassphraseKey: null,
        keystoreExportText: '',
        confirmOverwriteKeystore: false,
        busy: null,
        ksStatus: '',
        ksStatusKind: 'info',
        account: null,
      };
      const ctx: any = {
        state,
        keystoreVault: vault,
        t: (k: string) => k,
        tr: (_ru: string, en: string) => en,
        rerender: () => undefined,
        showToast: () => undefined,
        syncLeafTrackerFromKeystore: () => undefined,
        setLeafTrackerBroken: () => undefined,
      };
      await actionUnlockKeystore(ctx, PASS);
      expect(state.unlockedKeystore).not.toBeNull();
      expect(state.unlockedPassphrase).toBe('');
      expect(isPqPassphraseKey(state.unlockedPassphraseKey)).toBe(true);

      const createStorage = new MemoryStorage();
      const createVault = new AegisPqKeystoreVault(createStorage, AEGIS_KEYSTORE_STORAGE_KEY);
      const createState: any = {
        ...state,
        hasStoredKeystore: false,
        unlockedKeystore: null,
        unlockedPassphrase: '',
        unlockedPassphraseKey: null,
      };
      const createCtx: any = {
        ...ctx,
        state: createState,
        keystoreVault: createVault,
        onKeystoreCreated: () => undefined,
      };
      const origLoader = await import('../src/tma/src/pqKeystore');
      origLoader.setDefaultAegisWasmLoader(async () => fakeWasm());
      try {
        await actionCreateEncryptedKeystore(createCtx, PASS);
        expect(createState.unlockedKeystore).not.toBeNull();
        expect(createState.unlockedPassphrase).toBe('');
        expect(isPqPassphraseKey(createState.unlockedPassphraseKey)).toBe(true);
      } finally {
        origLoader.setDefaultAegisWasmLoader(async () => {
          throw new Error('WASM loader reset');
        });
      }
    } finally {
      restoreTestNavigator();
    }
  });

  it('builds OP_POS_ROTATE_ROOT payload hash and cell matching user_position.tolk and rejects invalid params', () => {
    const posAddr = Address.parseRaw(`0:${'22'.repeat(32)}`);
    const currentRoot = 'aa'.repeat(32);
    const newRoot = 'bb'.repeat(32);
    const newPkSeed = 'cc'.repeat(32);
    const newBackup = 'dd'.repeat(32);
    const opId = 0x0102030405060708n;
    const validUntil = 1_800_000_000;
    const sigCell = beginCell().storeUint(0xdeadbeef, 32).endCell();

    const payloadHash = buildPosRotateRootPayloadHash({
      opId,
      newXmssRootHex: newRoot,
      newPkSeedHex: newPkSeed,
      newHeight: 12,
      newTep911BackupHashHex: newBackup,
    });

    // Independent SHA-256 over exact 872-bit (109-byte) preimage matching UserPosition.ts::hashRotateRootPayload.
    const expectedBuf = Buffer.concat([
      Buffer.from([0xae, 0x10, 0x00, 0x13]),
      Buffer.from('0102030405060708', 'hex'),
      Buffer.from(newRoot, 'hex'),
      Buffer.from(newPkSeed, 'hex'),
      Buffer.from([12]),
      Buffer.from(newBackup, 'hex'),
    ]);
    expect(expectedBuf.length).toBe(109);
    const expectedHash = createHash('sha256').update(expectedBuf).digest();
    expect(Buffer.from(payloadHash).equals(expectedHash)).toBe(true);

    const built = buildPosRotateRootTx({
      userPositionAddress: posAddr,
      currentXmssRootHex: currentRoot,
      opId,
      newXmssRootHex: newRoot,
      newPkSeedHex: newPkSeed,
      newHeight: 12,
      newTep911BackupHashHex: newBackup,
      leafIdx: 7,
      validUntil,
      sigCell,
    });
    expect(built.payloadHashHex).toBe(expectedHash.toString('hex'));

    const slice = built.payloadCell.beginParse();
    expect(slice.loadUint(32)).toBe(OP_POS_ROTATE_ROOT);
    expect(slice.loadUintBig(64)).toBe(opId);
    expect(slice.loadUintBig(256)).toBe(BigInt(`0x${newRoot}`));
    expect(slice.loadUintBig(256)).toBe(BigInt(`0x${newPkSeed}`));
    expect(slice.loadUint(8)).toBe(12);
    expect(slice.loadUintBig(256)).toBe(BigInt(`0x${newBackup}`));
    expect(slice.loadUint(32)).toBe(7);
    expect(slice.loadUint(32)).toBe(validUntil);
    expect(slice.loadRef().equals(sigCell)).toBe(true);
    expect(slice.remainingBits).toBe(0);
    expect(slice.remainingRefs).toBe(0);

    expect(() =>
      buildPosRotateRootTx({
        userPositionAddress: posAddr,
        opId,
        newXmssRootHex: '00'.repeat(32),
        newPkSeedHex: newPkSeed,
        newHeight: 12,
        leafIdx: 0,
        validUntil,
        sigCell,
      })
    ).toThrow(/non-zero/i);

    expect(() =>
      buildPosRotateRootTx({
        userPositionAddress: posAddr,
        opId,
        newXmssRootHex: newRoot,
        newPkSeedHex: '00'.repeat(32),
        newHeight: 12,
        leafIdx: 0,
        validUntil,
        sigCell,
      })
    ).toThrow(/non-zero/i);

    expect(() =>
      buildPosRotateRootTx({
        userPositionAddress: posAddr,
        currentXmssRootHex: newRoot,
        opId,
        newXmssRootHex: newRoot,
        newPkSeedHex: newPkSeed,
        newHeight: 12,
        leafIdx: 0,
        validUntil,
        sigCell,
      })
    ).toThrow(/differ/i);
  });

  it('pqKeyModal fixes setup tag, renders 4-slot picker, mismatch banner, and active-position replace gate', () => {
    const restore = installMiniDocument();
    try {
      const ksFixture: any = {
        public: {
          root_hex: 'aa'.repeat(32),
          pk_seed_hex: 'bb'.repeat(32),
          fingerprint_sha256: 'cc'.repeat(32),
          height: 12,
          leaf_count: 4096,
          slot_capacity: 1024,
          slots: [
            { slot: 0, capacity: 1024, next_leaf: 1024, bitmap: '0xffffffffffffffff' },
            { slot: 1, capacity: 1024, next_leaf: 12, bitmap: '0x0000000000000fff' },
            { slot: 2, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
            { slot: 3, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
          ],
        },
      };
      const onSelectSlot = jest.fn();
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

      const findByClassName = (node: MiniEl, cls: string): MiniEl | null => {
        if (node.className.split(/\s+/).includes(cls)) return node;
        for (const child of node.children) {
          const hit = findByClassName(child, cls);
          if (hit) return hit;
        }
        return null;
      };
      const setup = buildPqKeyModal(base) as unknown as MiniEl;
      const setupTag = findByClassName(setup, 'pq-status-tag');
      expect(setupTag).not.toBeNull();
      expect(setupTag!.className).toContain('setup');
      expect(textOf(setupTag)).toBe('Not set up');
      expect(textOf(setupTag)).not.toContain('Ready');

      const active = buildPqKeyModal({
        ...base,
        keystore: ksFixture,
        unlockedKeystore: ksFixture,
        hasStoredKeystore: true,
        selectedSlot: 1,
        hasActiveOnchainPositions: true,
        onSelectSlot,
        markets: [
          {
            marketId: 0,
            label: 'GRAM / USDT',
            activated: true,
            mismatchedRoot: true,
            expectedKeyId: '111111…222222',
          },
        ],
      }) as unknown as MiniEl;

      expect(findById(active, 'pqSlotBtn-0')).not.toBeNull();
      expect(findById(active, 'pqSlotBtn-1')).not.toBeNull();
      expect(findById(active, 'pqSlotBtn-2')).not.toBeNull();
      expect(findById(active, 'pqSlotBtn-3')).not.toBeNull();
      expect(findById(active, 'pqSlotBtn-0')!.className).toContain('exhausted');
      expect(findById(active, 'pqSlotBtn-1')!.className).toContain('active');
      findById(active, 'pqSlotBtn-2')!.click();
      expect(onSelectSlot).toHaveBeenCalledWith(2);

      const banner = findById(active, 'pqKeyMismatchBanner');
      expect(banner).not.toBeNull();
      expect(textOf(banner)).toContain('111111…222222');
      expect(textOf(active)).toContain('Different key · 111111…222222');

      findById(active, 'pqKeyReplaceBtn')!.click();
      const check = findById(active, 'pqKeyReplaceDangerCheck')!;
      const confirmBtn = findById(active, 'pqKeyReplaceConfirmBtn')!;
      expect(check).not.toBeNull();
      expect(confirmBtn.disabled).toBe(true);
      confirmBtn.click();
      expect(base.onReplace).not.toHaveBeenCalled();

      check.checked = true;
      for (const fn of check.listeners.get('change') ?? []) fn({ target: check });
      expect(confirmBtn.disabled).toBe(false);
      confirmBtn.click();
      expect(base.onReplace).toHaveBeenCalledTimes(1);
    } finally {
      restore();
    }
  });

  it('rolls over signing slot when Slot 0 is exhausted and persists selected slot safely', () => {
    const storage = new MemoryStorage();
    expect(loadSelectedPqSlot(storage)).toBe(0);
    expect(saveSelectedPqSlot(storage, 2)).toBe(2);
    expect(storage.getItem(AEGIS_SELECTED_SLOT_STORAGE_KEY)).toBe('2');
    expect(loadSelectedPqSlot(storage)).toBe(2);
    storage.setItem(AEGIS_SELECTED_SLOT_STORAGE_KEY, '99');
    expect(loadSelectedPqSlot(storage)).toBe(0);
    expect(saveSelectedPqSlot(storage, 9)).toBe(3);

    const makeKs = (nextLeaves: [number, number, number, number]): any => ({
      public: {
        height: 12,
        leaf_count: 4096,
        slot_capacity: 1024,
        slots: nextLeaves.map((next_leaf, slot) => ({
          slot,
          capacity: 1024,
          next_leaf,
          bitmap: '0x0000000000000000',
        })),
      },
    });

    const meters = resolveAegisPqSignatureMeters(makeKs([1024, 12, 0, 0]), 1);
    expect(meters.remaining).toBe(3060);
    expect(meters.slotIndex).toBe(1);
    expect(meters.slotRemaining).toBe(1012);

    expect(resolveAvailableSigningSlot(makeKs([1024, 0, 0, 0]), 0)).toEqual({
      slot: 1,
      rolledOver: true,
    });
    expect(resolveAvailableSigningSlot(makeKs([10, 0, 0, 0]), 0)).toEqual({
      slot: 0,
      rolledOver: false,
    });
    expect(resolveAvailableSigningSlot(makeKs([1024, 1024, 1024, 1024]), 0)).toBeNull();
  });

  it('blocks trade signing and warns in #tradePqStatusCard when local PQ root mismatches on-chain position', async () => {
    const restore = installMiniDocument();
    try {
      const market = DEMO_MARKETS[0]!;
      const localRoot = 'aa'.repeat(32);
      const chainRoot = 'ff'.repeat(32);
      const pos: any = {
        marketId: 0,
        isSunset: false,
        positionAddress: `0:${'22'.repeat(32)}`,
        colAmount: '2000000000000',
        supAmount: '0',
        debtAmount: '0',
        pendingWdCol: '0',
        pendingWdSup: '0',
        pqInitialized: true,
        pqXmssRootHex: chainRoot,
      };
      const unlockedKs: any = {
        public: {
          root_hex: localRoot,
          height: 12,
          leaf_count: 4096,
          slot_capacity: 1024,
          slots: [
            { slot: 0, capacity: 1024, next_leaf: 1, bitmap: '0x0000000000000001' },
            { slot: 1, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
            { slot: 2, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
            { slot: 3, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
          ],
        },
      };
      const ctx = makeUiCtx(
        {
          walletAddressRaw: () => `0:${'11'.repeat(32)}`,
          walletMode: 'tonconnect',
          walletConnectedChain: () => '-3',
          currentNetworkId: () => -3,
          resolveSelectedPoolAddress: () => `0:${'44'.repeat(32)}`,
          resolveActivePositionRecord: () => pos,
        } as any,
        {
          mode: 'testnet',
          action: 'borrow',
          amountInput: '10',
          poolAddressInput: '',
          unlockedKeystore: unlockedKs,
          unlockedPassphrase: PASS,
          account: { address: `0:${'11'.repeat(32)}`, positions: [pos] },
        }
      );

      expect(resolveActiveMarketPqRootMismatch(ctx, market)).toEqual({
        expectedRootHex: chainRoot,
        localRootHex: localRoot,
      });

      const host = new MiniEl('div');
      fillTradePreview(ctx, host as any, market);
      expect(textOf(findById(host, 'tradePqStatusCard'))).toContain('Different key · Restore');

      const actions = createTradeActions(ctx);
      await actions.handlePrimaryAction();
      expect(ctx.state.signError).toContain('locked to Quantum Key');
      expect(ctx.state.signError).toContain('ffffff…ffffff');
    } finally {
      restore();
    }
  });

  it('wires buildPosInitPrompt to onRequestPqInitSetup and surfaces backup-confirmation errors in appMain', () => {
    const restore = installMiniDocument();
    try {
      const market = DEMO_MARKETS[0]!;
      const onRequestPqInitSetup = jest.fn(() => true);
      const onOpenSettings = jest.fn();
      const pos: any = {
        marketId: 0,
        isSunset: false,
        positionAddress: `0:${'33'.repeat(32)}`,
        colAmount: '1000000000',
        supAmount: '0',
        debtAmount: '0',
        pendingWdCol: '0',
        pendingWdSup: '0',
        pqInitialized: false,
      };
      const prompt = buildPosInitPrompt(
        makeUiCtx(
          {
            walletAddressRaw: () => `0:${'11'.repeat(32)}`,
            resolveActivePositionRecord: () => pos,
            onRequestPqInitSetup,
            onOpenSettings,
          } as any,
          {
            mode: 'testnet',
            action: 'borrow',
            unlockedKeystore: null,
            account: { address: `0:${'11'.repeat(32)}`, positions: [pos] },
          }
        ),
        market
      ) as unknown as MiniEl;
      expect(prompt).not.toBeNull();
      const openBtn = findById(prompt, 'btn-pos-init-open-key');
      expect(openBtn).not.toBeNull();
      openBtn!.click();
      expect(onRequestPqInitSetup).toHaveBeenCalledWith(0);
      expect(onOpenSettings).not.toHaveBeenCalled();

      const appMainSrc = fs.readFileSync(
        path.resolve(__dirname, '../src/tma/src/appMain.ts'),
        'utf8'
      );
      const closeRecStart = appMainSrc.indexOf('function closeRecoveryModal');
      const closeRecEnd = appMainSrc.indexOf('\nfunction downloadRecoveryKeystoreFile', closeRecStart);
      const closeRecSlice = appMainSrc.slice(closeRecStart, closeRecEnd);
      expect(closeRecSlice).toContain('Could not save backup confirmation. Please try again.');
      expect(closeRecSlice).toContain('openMandatoryRecoveryBackup');
      expect(closeRecSlice).toContain('pendingPqInitMarketId');
      expect(closeRecSlice).toContain('handlePqActivateMarket(resumeInitMarketId)');
    } finally {
      restore();
    }
  });

  describe('Wave 1 hardening regressions', () => {
    it('isPqPassphraseKey rejects forged plain objects and throwing getters, and accepts a real PBKDF2 CryptoKey', async () => {
      const forged = {
        type: 'secret',
        extractable: false,
        algorithm: { name: 'PBKDF2' },
        usages: ['deriveKey'],
      } as unknown as CryptoKey;
      expect(() => isPqPassphraseKey(forged)).not.toThrow();
      expect(isPqPassphraseKey(forged)).toBe(false);

      const spoofedTag = {
        [Symbol.toStringTag]: 'CryptoKey',
        type: 'secret',
        extractable: false,
        algorithm: { name: 'PBKDF2' },
        usages: ['deriveKey'],
      } as unknown as CryptoKey;
      expect(Object.prototype.toString.call(spoofedTag)).toBe('[object CryptoKey]');
      expect(() => isPqPassphraseKey(spoofedTag)).not.toThrow();
      expect(isPqPassphraseKey(spoofedTag)).toBe(false);

      const throwingGetters = {
        get type(): string {
          throw new Error('type getter boom');
        },
        get extractable(): boolean {
          throw new Error('extractable getter boom');
        },
        get algorithm(): { name: string } {
          throw new Error('algorithm getter boom');
        },
        get usages(): string[] {
          throw new Error('usages getter boom');
        },
      } as unknown as CryptoKey;
      expect(() => isPqPassphraseKey(throwingGetters)).not.toThrow();
      expect(isPqPassphraseKey(throwingGetters)).toBe(false);

      const throwingTag = {
        get [Symbol.toStringTag](): string {
          throw new Error('toStringTag getter boom');
        },
      } as unknown as CryptoKey;
      expect(() => isPqPassphraseKey(throwingTag)).not.toThrow();
      expect(isPqPassphraseKey(throwingTag)).toBe(false);

      const realKey = await importAegisPqPassphraseKey(PASS);
      expect(isPqPassphraseKey(realKey)).toBe(true);
      expect(realKey.type).toBe('secret');
      expect(realKey.extractable).toBe(false);
      expect(realKey.algorithm.name).toBe('PBKDF2');
      expect(realKey.usages).toContain('deriveKey');
    });

    it('decryptAegisPqKeystore exposes masterSeedHex as a lazy getter reflecting the zeroized seed', async () => {
      const ks = await makeKeystore(0x31, 4);
      const decrypted = await decryptAegisPqKeystore(ks, PASS);
      expect(decrypted.masterSeedHex).toBe('31'.repeat(32));
      const descriptor = Object.getOwnPropertyDescriptor(decrypted, 'masterSeedHex');
      expect(descriptor).toBeDefined();
      expect(typeof descriptor?.get).toBe('function');
      decrypted.masterSeed.fill(0);
      expect(decrypted.masterSeedHex).toBe('00'.repeat(32));
    });

    it('resolveAegisPqSignatureMeters and resolveAvailableSigningSlot fail closed on malformed, sparse, negative and zero-capacity slots', () => {
      const empty = {
        remaining: 0,
        total: 0,
        slotRemaining: 0,
        slotCapacity: 0,
        slotIndex: 0,
        slotCount: 0,
        slots: [],
      };
      const emptyShapes: any[] = [
        null,
        undefined,
        {},
        { public: null },
        { public: {} },
        { public: { slots: [] } },
        { public: { leaf_count: 4096, slot_capacity: 1024, slots: [] } },
      ];
      for (const shape of emptyShapes) {
        expect(() => resolveAegisPqSignatureMeters(shape)).not.toThrow();
        expect(resolveAegisPqSignatureMeters(shape)).toEqual(empty);
        expect(() => resolveAvailableSigningSlot(shape, 0)).not.toThrow();
        expect(resolveAvailableSigningSlot(shape, 0)).toBeNull();
      }
      const throwingKs = {
        get public(): unknown {
          throw new Error('public getter boom');
        },
      };
      expect(resolveAegisPqSignatureMeters(throwingKs as any)).toEqual(empty);
      expect(resolveAvailableSigningSlot(throwingKs as any, 0)).toBeNull();

      const malformedSlots: any[] = [];
      malformedSlots[0] = null;
      malformedSlots[2] = undefined;
      malformedSlots[3] = { slot: 3, capacity: 0, next_leaf: 0 };
      malformedSlots[4] = { capacity: 1024, next_leaf: -5 };
      malformedSlots[5] = { slot: 5, capacity: 1024, next_leaf: Number.NaN };
      const malformedKs = {
        public: { leaf_count: 4096, slot_capacity: 1024, slots: malformedSlots },
      };
      const meters = resolveAegisPqSignatureMeters(malformedKs as any, 0);
      expect(meters.remaining).toBe(0);
      expect(meters.total).toBe(0);
      expect(meters.slotRemaining).toBe(0);
      expect(meters.slotCapacity).toBe(0);
      expect(meters.slotCount).toBe(malformedSlots.length);
      expect(meters.slots.every((entry) => entry.remaining === 0 && entry.capacity === 0)).toBe(true);
      expect(resolveAvailableSigningSlot(malformedKs as any, 0)).toBeNull();

      const sparseUsable: any[] = [];
      sparseUsable[2] = { slot: 2, capacity: 1024, next_leaf: 0 };
      const sparseUsableKs = { public: { leaf_count: 4096, slots: sparseUsable } };
      const sparseMeters = resolveAegisPqSignatureMeters(sparseUsableKs as any, 0);
      expect(sparseMeters.remaining).toBe(1024);
      expect(sparseMeters.total).toBe(1024);
      expect(sparseMeters.slots.map((entry) => entry.slot)).toEqual([0, 1, 2]);
      expect(resolveAvailableSigningSlot(sparseUsableKs as any, 0)).toEqual({
        slot: 2,
        rolledOver: true,
      });
      expect(
        resolveAvailableSigningSlot(
          { public: { slots: [{ slot: 0, capacity: 0, next_leaf: 0 }] } } as any,
          0
        )
      ).toBeNull();
    });

    it('parseUserPositionRecord validates and normalizes pqXmssRootHex', () => {
      const base = {
        marketId: 0,
        marketName: 'TON / USDT',
        colAmount: '0',
        supAmount: '0',
        debtAmount: '0',
        healthFactor: 1,
        pendingWdCol: '0',
        pendingWdSup: '0',
      };
      const lower = 'ab'.repeat(32);
      expect(parseUserPositionRecord({ ...base, pqXmssRootHex: lower }).pqXmssRootHex).toBe(lower);
      expect(
        parseUserPositionRecord({ ...base, pqXmssRootHex: `0X${'AB'.repeat(32)}` }).pqXmssRootHex
      ).toBe(lower);
      expect(
        parseUserPositionRecord({ ...base, pqXmssRootHex: `0x${'Cd'.repeat(32)}` }).pqXmssRootHex
      ).toBe('cd'.repeat(32));
      expect(parseUserPositionRecord({ ...base, pqXmssRootHex: '' }).pqXmssRootHex).toBeNull();
      expect(parseUserPositionRecord({ ...base, pqXmssRootHex: '   ' }).pqXmssRootHex).toBeNull();
      expect(parseUserPositionRecord({ ...base, pqXmssRootHex: null }).pqXmssRootHex).toBeNull();
      const omitted = parseUserPositionRecord(base);
      expect(omitted.pqXmssRootHex).toBeUndefined();
      expect(Object.prototype.hasOwnProperty.call(omitted, 'pqXmssRootHex')).toBe(false);
      for (const bad of [
        'ab'.repeat(31),
        'ab'.repeat(32) + '00',
        `0x${'zz'.repeat(32)}`,
        '0x',
        123,
        {},
      ]) {
        expect(() => parseUserPositionRecord({ ...base, pqXmssRootHex: bad })).toThrow(
          /pqXmssRootHex/
        );
      }
    });

    it('buildPosRotateRootTx rejects expired validUntil and out-of-range leafIdx for currentHeight', () => {
      const posAddr = Address.parseRaw(`0:${'22'.repeat(32)}`);
      const sigCell = beginCell().storeUint(0xdeadbeef, 32).endCell();
      const base = {
        userPositionAddress: posAddr,
        currentXmssRootHex: 'aa'.repeat(32),
        opId: 0x0102030405060708n,
        newXmssRootHex: 'bb'.repeat(32),
        newPkSeedHex: 'cc'.repeat(32),
        newHeight: 12,
        newTep911BackupHashHex: 'dd'.repeat(32),
        leafIdx: 15,
        validUntil: 1_800_000_000,
        currentHeight: 4,
        sigCell,
      };
      expect(() => buildPosRotateRootTx({ ...base, nowSec: 1_800_000_000 })).toThrow(
        /validUntil must be greater than nowSec/
      );
      expect(() => buildPosRotateRootTx({ ...base, nowSec: 1_800_000_001 })).toThrow(
        /validUntil must be greater than nowSec/
      );
      expect(() => buildPosRotateRootTx({ ...base, leafIdx: 16 })).toThrow(
        /leafIdx must be less than 16/
      );
      expect(() => buildPosRotateRootTx({ ...base, currentHeight: 2, leafIdx: 4 })).toThrow(
        /leafIdx must be less than 4/
      );
      expect(() => buildPosRotateRootTx({ ...base, nowSec: 1_799_999_999 })).not.toThrow();
      expect(() => buildPosRotateRootTx({ ...base, currentHeight: 4, leafIdx: 15 })).not.toThrow();
      expect(() => buildPosRotateRootTx({ ...base, nowSec: Number.NaN })).toThrow(RangeError);
      expect(() => buildPosRotateRootTx({ ...base, nowSec: Number.POSITIVE_INFINITY })).toThrow(
        RangeError
      );
      expect(() => buildPosRotateRootTx({ ...base, nowSec: -1 })).toThrow(RangeError);
      expect(() =>
        buildPosRotateRootTx({ ...base, nowSec: '1800000000' as any })
      ).toThrow(RangeError);
      expect(() =>
        buildPosRotateRootTx({ ...base, currentXmssRootHex: 123 as any })
      ).toThrow(TypeError);
    });

    it('buildPqKeyModal shows the mismatch banner while locked, alerts on replace confirm, and labels slot buttons', () => {
      const restore = installMiniDocument();
      try {
        const ksFixture: any = {
          public: {
            root_hex: 'aa'.repeat(32),
            pk_seed_hex: 'bb'.repeat(32),
            fingerprint_sha256: 'cc'.repeat(32),
            height: 12,
            leaf_count: 4096,
            slot_capacity: 1024,
            slots: [
              { slot: 0, capacity: 1024, next_leaf: 1024, bitmap: '0xffffffffffffffff' },
              { slot: 1, capacity: 1024, next_leaf: 12, bitmap: '0x0000000000000fff' },
              { slot: 2, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
              { slot: 3, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
            ],
          },
        };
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
          onSelectSlot: jest.fn(),
        };
        const locked = buildPqKeyModal({
          ...base,
          keystore: ksFixture,
          unlockedKeystore: null,
          hasStoredKeystore: true,
          markets: [
            {
              marketId: 0,
              label: 'GRAM / USDT',
              activated: true,
              mismatchedRoot: true,
              expectedKeyId: '111111…222222',
            },
          ],
        }) as unknown as MiniEl;
        expect(textOf(locked)).toContain('Locked');
        const lockedBanner = findById(locked, 'pqKeyMismatchBanner');
        expect(lockedBanner).not.toBeNull();
        expect(lockedBanner!.getAttribute('role')).toBe('alert');
        expect(textOf(lockedBanner)).toContain('111111…222222');

        findById(locked, 'pqKeyReplaceBtn')!.click();
        const confirmBar = findById(locked, 'pqKeyReplaceConfirmBar');
        expect(confirmBar).not.toBeNull();
        expect(confirmBar!.getAttribute('role')).toBe('region');
        expect(confirmBar!.getAttribute('aria-label')).toBeTruthy();
        const findConfirmWarning = (node: MiniEl): MiniEl | null => {
          if (node.className.split(/\s+/).includes('pq-confirm-warning')) return node;
          for (const child of node.children) {
            const hit = findConfirmWarning(child);
            if (hit) return hit;
          }
          return null;
        };
        const confirmWarning = findConfirmWarning(confirmBar!);
        expect(confirmWarning).not.toBeNull();
        expect(confirmWarning!.getAttribute('role')).toBe('alert');

        const onSelectSlot = jest.fn();
        const active = buildPqKeyModal({
          ...base,
          keystore: ksFixture,
          unlockedKeystore: ksFixture,
          hasStoredKeystore: true,
          selectedSlot: 1,
          markets: [],
          onSelectSlot,
        }) as unknown as MiniEl;
        const slot0 = findById(active, 'pqSlotBtn-0');
        const slot1 = findById(active, 'pqSlotBtn-1');
        const slot2 = findById(active, 'pqSlotBtn-2');
        expect(slot0).not.toBeNull();
        expect(slot1).not.toBeNull();
        expect(slot2).not.toBeNull();
        expect(slot0!.getAttribute('aria-label')).toBe(
          'Device slot 1: 0 / 1,024 signatures left, exhausted'
        );
        expect(slot1!.getAttribute('aria-label')).toBe(
          'Device slot 2: 1,012 / 1,024 signatures left, active'
        );
        expect(slot2!.getAttribute('aria-label')).toBe(
          'Device slot 3: 1,024 / 1,024 signatures left, available'
        );
      } finally {
        restore();
      }
    });

    it('buildRecoveryModal renders recoveryBackupError with role alert when backupError is set', () => {
      const restore = installMiniDocument();
      try {
        const props: any = {
          lang: 'en',
          mode: 'mandatory-backup',
          keystoreJson: '{"version":1,"root_hex":"' + 'aa'.repeat(32) + '"}',
          rootHex: 'aa'.repeat(32),
          savedMethod: 'file',
          confirmed: true,
          codeRevealed: false,
          restoreInput: '',
          restoreError: null,
          backupError: 'Could not save backup confirmation. Please try again.',
          busy: false,
          onDownloadFile: jest.fn(),
          onCopyCode: jest.fn(),
          onToggleRevealCode: jest.fn(),
          onToggleConfirm: jest.fn(),
          onRestoreInput: jest.fn(),
          onRestoreFileSelected: jest.fn(),
          onSubmitRestore: jest.fn(),
          onSwitchMode: jest.fn(),
          onCompleteOrClose: jest.fn(),
        };
        const modal = buildRecoveryModal(props) as unknown as MiniEl;
        const error = findById(modal, 'recoveryBackupError');
        expect(error).not.toBeNull();
        expect(error!.getAttribute('role')).toBe('alert');
        expect(textOf(error)).toContain('Could not save backup confirmation');
        const noError = buildRecoveryModal({ ...props, backupError: null }) as unknown as MiniEl;
        expect(findById(noError, 'recoveryBackupError')).toBeNull();
      } finally {
        restore();
      }
    });

    it('createTradeActions rolls over to Slot 1 in Demo mode, persists the slot, and toasts', async () => {
      installLocks();
      const loaderModule = await import('../src/tma/src/pqKeystore');
      loaderModule.setDefaultAegisWasmLoader(async () => fakeWasm());
      try {
        const storage = new MemoryStorage();
        const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
        const ks = await createAegisPqKeystore({
          masterSeed: new Uint8Array(32).fill(0x41),
          pkSeed: new Uint8Array(32).fill(0x42),
          height: 12,
          passphrase: PASS,
          wasm: fakeWasm(),
          slots: [
            { slot: 0, capacity: 1024, next_leaf: 1024, bitmap: '0xffffffffffffffff' },
            { slot: 1, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
            { slot: 2, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
            { slot: 3, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
          ],
        });
        await saveAegisPqKeystoreToVaultLocked({
          vault,
          keystore: ks,
          expectedKeystore: null,
          backupConfirmed: true,
        });
        const walletRaw = `0:${'11'.repeat(32)}`;
        const showToast = jest.fn();
        const syncLeafTrackerFromKeystore = jest.fn();
        const ctx = makeUiCtx(
          {
            walletAddressRaw: () => walletRaw,
            ownerRaw: () => walletRaw,
            walletMode: 'watch',
            resolveActivePositionRecord: () => null,
            keystoreVault: vault,
            showToast,
            syncLeafTrackerFromKeystore,
            reconcileKeystoreFromVault: () => vault.loadKeystore(),
            runKytScreenedAction: async (
              _actors: Array<string | null | undefined>,
              _label: string,
              fn: () => Promise<any> | any
            ) => ({ allowed: true, result: await fn() } as any),
            fetchAccount: async () => undefined,
            nextOpId: () => 0x1234n,
            currentNetworkId: () => -3,
          } as any,
          {
            mode: 'demo',
            action: 'withdraw_sup',
            selectedMarketId: 0,
            amountInput: '10',
            guardInput: '0',
            recipientInput: '',
            poolAddressInput: '',
            userPositionAddressInput: '',
            selectedSlot: 0,
            unlockedKeystore: ks,
            unlockedPassphrase: PASS,
            unlockedPassphraseKey: null,
            account: null,
            built: null,
            buildError: null,
            signError: null,
            lastTxSent: false,
            localTestApplied: false,
            busy: null,
            inlinePqPrompt: false,
          }
        );
        const actions = createTradeActions(ctx);
        await actions.handleSignAndBuild();

        expect(ctx.state.signError).toBeNull();
        expect(ctx.state.buildError).toBeNull();
        expect(ctx.state.selectedSlot).toBe(1);
        expect(storage.getItem(AEGIS_SELECTED_SLOT_STORAGE_KEY)).toBe('1');
        expect(ctx.state.lastSign?.leafIdx).toBe(1024);
        expect(ctx.state.lastSign?.slot).toBe(1);
        expect(ctx.state.built?.signed).toBe(true);
        expect(ctx.state.unlockedKeystore?.public.slots[1]?.next_leaf).toBe(1);
        expect(vault.loadKeystore()?.public.slots[1]?.next_leaf).toBe(1);
        expect(showToast).toHaveBeenCalledWith(
          expect.stringContaining('Switched to Device slot 2')
        );
        expect(showToast).toHaveBeenCalledWith(
          expect.stringContaining('previous slot had 0 signatures left')
        );
        expect(showToast).toHaveBeenCalledWith('toast_signed_verified');
        expect(syncLeafTrackerFromKeystore).toHaveBeenCalled();
      } finally {
        loaderModule.setDefaultAegisWasmLoader(async () => {
          throw new Error('WASM loader reset');
        });
        restoreTestNavigator();
      }
    });

    it('resolveActiveMarketPqRootMismatch ignores sunset positions for the lone-active-position fallback', () => {
      const market = DEMO_MARKETS[0]!;
      const localRoot = 'aa'.repeat(32);
      const chainRoot = 'ff'.repeat(32);
      const activePos: any = {
        marketId: 0,
        isSunset: false,
        positionAddress: `0:${'22'.repeat(32)}`,
        colAmount: '0',
        supAmount: '0',
        debtAmount: '0',
        pendingWdCol: '0',
        pendingWdSup: '0',
      };
      const sunsetPos: any = {
        marketId: 1,
        isSunset: true,
        positionAddress: `0:${'33'.repeat(32)}`,
        colAmount: '0',
        supAmount: '0',
        debtAmount: '0',
        pendingWdCol: '0',
        pendingWdSup: '0',
      };
      const localKs: any = { public: { root_hex: localRoot } };
      const baseCtx = makeUiCtx(
        {
          currentNetworkId: () => -3,
          resolveActivePositionRecord: () => activePos,
          resolveSelectedPoolAddress: () => null,
        } as any,
        {
          mode: 'testnet',
          unlockedKeystore: localKs,
          unlockedPassphrase: PASS,
          account: {
            address: `0:${'11'.repeat(32)}`,
            xmssRootHex: chainRoot,
            positions: [activePos, sunsetPos],
          },
        }
      );
      expect(resolveActiveMarketPqRootMismatch(baseCtx, market)).toEqual({
        expectedRootHex: chainRoot,
        localRootHex: localRoot,
      });

      const secondActive: any = {
        ...activePos,
        marketId: 1,
        positionAddress: `0:${'44'.repeat(32)}`,
      };
      const multiCtx = makeUiCtx(
        {
          currentNetworkId: () => -3,
          resolveActivePositionRecord: () => activePos,
          resolveSelectedPoolAddress: () => null,
        } as any,
        {
          mode: 'testnet',
          unlockedKeystore: localKs,
          unlockedPassphrase: PASS,
          account: {
            address: `0:${'11'.repeat(32)}`,
            xmssRootHex: chainRoot,
            positions: [activePos, secondActive, sunsetPos],
          },
        }
      );
      expect(resolveActiveMarketPqRootMismatch(multiCtx, market)).toBeNull();
    });

    it('humanizePreSignError maps on-chain PQ root mismatch to the friendly locked-market message', () => {
      const ctx = makeUiCtx(
        { devModeAvailable: () => false } as any,
        { devModeUnlocked: false }
      );
      expect(humanizePreSignError(ctx, 'On-chain PQ root does not match local keystore')).toBe(
        'This market is locked to a different Quantum Key. Restore the matching backup before signing.'
      );
      const devCtx = makeUiCtx({}, { devModeUnlocked: true });
      expect(humanizePreSignError(devCtx, 'On-chain PQ root does not match local keystore')).toBe(
        'On-chain PQ root does not match local keystore'
      );
    });

    it('actionImportKeystore clears unlocked credentials when post-save on-chain reconciliation fails', async () => {
      installLocks();
      const precheckSpy = jest
        .spyOn(pqOnchainGate, 'precheckRestoredKeystoreAgainstOnchain')
        .mockResolvedValue({ trailsOnchain: true, checked: 1, matchingPositions: 1 });
      const reconcileSpy = jest
        .spyOn(pqOnchainGate, 'reconcileKeystoreAcrossOnchainPositions')
        .mockRejectedValue(new Error('on-chain slot reconciliation failed'));
      try {
        const storage = new MemoryStorage();
        const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
        const ks = await makeKeystore(0x53, 12);
        const staleKey = await importAegisPqPassphraseKey(PASS);
        const positions = [{ positionAddress: REAL_POSITION_ADDRESS, isSunset: false }];
        const state: any = {
          mode: 'testnet',
          hasStoredKeystore: false,
          confirmOverwriteImport: false,
          keystoreImportText: exportAegisPqKeystoreJson(ks),
          unlockedKeystore: ks,
          unlockedPassphrase: 'stale-passphrase',
          unlockedPassphraseKey: staleKey,
          busy: null,
          ksStatus: '',
          ksStatusKind: 'info',
          account: { positions },
        };
        const ctx: any = {
          state,
          keystoreVault: vault,
          t: (key: string) => key,
          tr: (_ru: string, en: string) => en,
          rerender: jest.fn(),
          showToast: jest.fn(),
          syncLeafTrackerFromKeystore: jest.fn(),
          setLeafTrackerBroken: jest.fn(),
          currentNetworkId: () => -3,
        };
        await actionImportKeystore(ctx, PASS);
        expect(precheckSpy).toHaveBeenCalledWith(
          expect.objectContaining({ mode: 'testnet', network: 'testnet', positions })
        );
        expect(reconcileSpy).toHaveBeenCalledTimes(1);
        expect(reconcileSpy.mock.calls[0]![0]).toEqual(
          expect.objectContaining({
            vault,
            mode: 'testnet',
            network: 'testnet',
            requireComplete: true,
          })
        );
        expect(state.unlockedKeystore).toBeNull();
        expect(state.unlockedPassphrase).toBe('');
        expect(state.unlockedPassphraseKey).toBeNull();
        expect(state.hasStoredKeystore).toBe(true);
        expect(state.ksStatusKind).toBe('error');
        expect(state.busy).toBeNull();
        expect(vault.loadKeystore()).not.toBeNull();
        expect(ctx.syncLeafTrackerFromKeystore).not.toHaveBeenCalled();
      } finally {
        precheckSpy.mockRestore();
        reconcileSpy.mockRestore();
        restoreTestNavigator();
      }
    });

    it('actionUnlockKeystore reconciles custom testnet with a non-extractable PBKDF2 CryptoKey', async () => {
      installLocks();
      const reconcileSpy = jest
        .spyOn(pqOnchainGate, 'reconcileKeystoreAcrossOnchainPositions')
        .mockImplementation(async (params: any) => ({
          keystore: params.expectedKeystore,
          updated: false,
          checked: 1,
          fastForwarded: 0,
          skippedMismatchedRoot: 0,
        }));
      try {
        const storage = new MemoryStorage();
        const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
        const ks = await makeKeystore(0x54, 12);
        await saveAegisPqKeystoreToVaultLocked({
          vault,
          keystore: ks,
          expectedKeystore: null,
          backupConfirmed: true,
        });
        const positions = [{ positionAddress: REAL_POSITION_ADDRESS, isSunset: false }];
        const state: any = {
          mode: 'custom',
          hasStoredKeystore: true,
          unlockedKeystore: null,
          unlockedPassphrase: 'legacy-should-clear',
          unlockedPassphraseKey: null,
          busy: null,
          ksStatus: '',
          ksStatusKind: 'info',
          account: { positions },
        };
        const ctx: any = {
          state,
          keystoreVault: vault,
          t: (key: string) => key,
          tr: (_ru: string, en: string) => en,
          rerender: jest.fn(),
          showToast: jest.fn(),
          syncLeafTrackerFromKeystore: jest.fn(),
          setLeafTrackerBroken: jest.fn(),
          currentNetworkId: () => -3,
        };
        await actionUnlockKeystore(ctx, PASS);
        expect(reconcileSpy).toHaveBeenCalledTimes(1);
        const params = reconcileSpy.mock.calls[0]![0] as any;
        expect(params.network).toBe('testnet');
        expect(params.mode).toBe('custom');
        expect(params.vault).toBe(vault);
        expect(params.requireComplete).toBe(true);
        expect(params.positions).toEqual(positions);
        expect(isPqPassphraseKey(params.passphrase)).toBe(true);
        const passKey = params.passphrase as CryptoKey;
        expect(passKey.type).toBe('secret');
        expect(passKey.extractable).toBe(false);
        expect(passKey.algorithm.name).toBe('PBKDF2');
        expect(passKey.usages).toContain('deriveKey');
        expect(state.unlockedKeystore?.public.root_hex).toBe(ks.public.root_hex);
        expect(state.unlockedPassphrase).toBe('');
        expect(state.unlockedPassphraseKey).toBe(passKey);
        expect(isPqPassphraseKey(state.unlockedPassphraseKey)).toBe(true);
        expect(state.ksStatusKind).toBe('ok');
        expect(state.busy).toBeNull();
      } finally {
        reconcileSpy.mockRestore();
        restoreTestNavigator();
      }
    });

    it('appMain gates replace-key protection and enforces the unconditional live-mode backup gate', () => {
      const appMain = fs.readFileSync(
        path.resolve(__dirname, '../src/tma/src/appMain.ts'),
        'utf8'
      );
      const reqStart = appMain.indexOf('function requiresReplaceKeyProtection(): boolean');
      const reqEnd = appMain.indexOf('function handlePqSelectSlot', reqStart);
      expect(reqStart).toBeGreaterThan(-1);
      const reqSlice = appMain.slice(reqStart, reqEnd);
      expect(reqSlice).toContain("if (state.mode === 'demo') return false;");
      expect(reqSlice).toMatch(
        /Boolean\(walletAdapter\.address\)\s*&&[\s\S]*state\.account !== null[\s\S]*!state\.accountError[\s\S]*!hasActiveOnchainPqPositions\(\)/
      );
      expect(reqSlice).toMatch(/return false;[\s\S]*return true;/);

      const modalStart = appMain.indexOf('function buildPqKeyModalNode(): HTMLElement');
      const modalEnd = appMain.indexOf('const issuedOpIds', modalStart);
      const modalSlice = appMain.slice(modalStart, modalEnd);
      expect(modalSlice).toContain('hasActiveOnchainPositions: requiresReplaceKeyProtection(),');
      expect(modalSlice).not.toContain('hasActiveOnchainPositions: markets.some');

      const replaceStart = appMain.indexOf('async function handlePqReplace(): Promise<void>');
      const replaceEnd = appMain.indexOf('async function handlePqActivateMarket', replaceStart);
      expect(replaceStart).toBeGreaterThan(-1);
      const replaceSlice = appMain.slice(replaceStart, replaceEnd);
      expect(replaceSlice).toMatch(
        /state\.mode !== 'demo'\s*&&\s*expectedKeystore\s*&&\s*!keystoreVault\.isBackupConfirmed\(expectedKeystore\)/
      );
      expect(replaceSlice).not.toContain('hasActiveOnchainPqPositions');
      expect(replaceSlice).toContain('openMandatoryRecoveryBackup(readStoredKeystoreJson() ?? \'\', {');
      expect(replaceSlice).toContain('error: tr(');
      expect(replaceSlice).toContain('state.pendingPqActionResume = false;');
      expect(replaceSlice).toContain('state.pendingPqInitMarketId = null;');
      expect(replaceSlice).toContain('state.pendingPqReplaceAfterBackup = true;');
      expect(replaceSlice).toContain("'Previous key backed up and removed.'");
      expect(replaceSlice.indexOf('isBackupConfirmed')).toBeLessThan(
        replaceSlice.indexOf('clearAegisPqKeystoreVaultLocked')
      );
      expect(appMain).toContain('pendingPqReplaceAfterBackup: boolean;');
      expect(appMain).toContain('recoveryClosing: boolean;');
      expect(appMain).toContain('busy: state.busy !== null || state.recoveryClosing,');

      const recNodeStart = appMain.indexOf('function buildRecoveryModalNode(): HTMLElement');
      const recNodeEnd = appMain.indexOf('\nfunction readStoredKeystoreSafe', recNodeStart);
      expect(recNodeEnd).toBeGreaterThan(recNodeStart);
      expect(appMain.slice(recNodeStart, recNodeEnd)).toContain(
        'backupError: state.recoveryBackupError,'
      );
    });

    it('closeRecoveryModal preserves pending PQ flags on optional close and mandatory persistence failure', () => {
      const appMain = fs.readFileSync(
        path.resolve(__dirname, '../src/tma/src/appMain.ts'),
        'utf8'
      );
      const closeStart = appMain.indexOf('function closeRecoveryModal(): void');
      const closeEnd = appMain.indexOf('\nfunction downloadRecoveryKeystoreFile', closeStart);
      expect(closeStart).toBeGreaterThan(-1);
      const closeSlice = appMain.slice(closeStart, closeEnd);
      const mandatoryGate = closeSlice.indexOf("if (state.recoverySavedMethod === 'none'");
      expect(mandatoryGate).toBeGreaterThan(-1);
      const optionalSlice = closeSlice.slice(0, mandatoryGate);
      expect(optionalSlice).toContain('if (!wasMandatory) {');
      expect(optionalSlice).toContain('state.recoveryModalOpen = false;');
      expect(optionalSlice).toContain('state.recoveryBackupError = null;');
      expect(optionalSlice).not.toContain('pendingPqActionResume');
      expect(optionalSlice).not.toContain('pendingPqInitMarketId');

      expect(closeSlice).toContain(
        "if (state.recoverySavedMethod === 'none' || !state.recoveryConfirmed) return;"
      );
      expect(closeSlice).toContain('if (state.recoveryClosing) return;');
      expect(closeSlice).toContain('state.recoveryClosing = true;');
      expect(closeSlice).toContain('const shouldReplace = state.pendingPqReplaceAfterBackup;');
      const catchIdx = closeSlice.indexOf('.catch(() => {');
      expect(catchIdx).toBeGreaterThan(-1);
      const thenIdx = closeSlice.lastIndexOf('.then(() => {', catchIdx);
      expect(thenIdx).toBeGreaterThan(-1);
      const thenSlice = closeSlice.slice(thenIdx, catchIdx);
      expect(thenSlice).toContain('state.recoveryClosing = false;');
      expect(thenSlice).toContain(
        "if (state.recoverySavedMethod === 'none' || !state.recoveryConfirmed) {"
      );
      expect(thenSlice).toContain('state.pendingPqActionResume = false;');
      expect(thenSlice).toContain('state.pendingPqInitMarketId = null;');
      expect(thenSlice).toContain('state.pendingPqReplaceAfterBackup = false;');
      expect(thenSlice).toContain('state.pqModalOpen = true;');
      expect(thenSlice).toContain('void handlePqReplace();');
      const thenResumeIdx = thenSlice.indexOf('resumeIfReady();');
      const thenFlushIdx = thenSlice.indexOf('flushDeferredModalRefresh();', thenResumeIdx);
      expect(thenResumeIdx).toBeGreaterThan(-1);
      expect(thenFlushIdx).toBeGreaterThan(thenResumeIdx);
      const catchEnd = closeSlice.indexOf("showToast(t('toast_error'));", catchIdx);
      expect(catchEnd).toBeGreaterThan(catchIdx);
      const catchSlice = closeSlice.slice(catchIdx, catchEnd);
      expect(catchSlice).toContain('state.recoveryClosing = false;');
      expect(catchSlice).toContain('openMandatoryRecoveryBackup(');
      expect(catchSlice).toContain('preserveProgress: true,');
      expect(catchSlice).toContain('error: tr(');
      expect(catchSlice).toContain('state.pqModalError = state.recoveryBackupError;');
      expect(catchSlice).not.toContain('pendingPqActionResume');
      expect(catchSlice).not.toContain('pendingPqInitMarketId');
      expect(catchSlice).not.toContain("state.recoverySavedMethod = 'none'");
      expect(catchSlice).not.toContain('state.recoveryConfirmed = false');

      const openStart = appMain.indexOf('function openMandatoryRecoveryBackup(');
      const openEnd = appMain.indexOf('\nfunction closeRecoveryModal', openStart);
      const openSlice = appMain.slice(openStart, openEnd);
      expect(openSlice).toContain('if (!preserveProgress) {');
      expect(openSlice).toContain("state.recoverySavedMethod = 'none';");
      expect(openSlice).toContain('state.recoveryConfirmed = false;');
      expect(openSlice).toContain('state.recoveryBackupError = opts?.error ?? null;');
    });

    it('appMain caches confirmed PQ state, uses background renders for reconciliation, and marks stacked modals inert', () => {
      const appMain = fs.readFileSync(
        path.resolve(__dirname, '../src/tma/src/appMain.ts'),
        'utf8'
      );
      expect(appMain).toContain('const confirmedPosPqCache = new Map<');
      expect(appMain).toContain(
        '{ pqInitialized: boolean; xmssRootHex: string | null; cachedAtMs: number }'
      );
      expect(appMain).toContain('const CONFIRMED_POS_PQ_CACHE_TTL_MS = 60_000;');
      expect(appMain).toContain(
        'function hydrateAccountWithConfirmedPqCache(account: UserAccountRecord | null): boolean'
      );
      const applyStart = appMain.indexOf('function applyConfirmedPqStateToAccount(');
      const applyEnd = appMain.indexOf('\nfunction accountPositionPqInitialized', applyStart);
      const applySlice = appMain.slice(applyStart, applyEnd);
      expect(applySlice).toContain('confirmedPosPqCache.set(key, {');
      expect(applySlice).toContain('hydrateAccountWithConfirmedPqCache(state.account);');

      const hydrateStart = appMain.indexOf('function hydrateAccountWithConfirmedPqCache');
      const hydrateEnd = appMain.indexOf('\nfunction applyConfirmedPqStateToAccount', hydrateStart);
      const hydrateSlice = appMain.slice(hydrateStart, hydrateEnd);
      expect(hydrateSlice).toContain('const cached = confirmedPosPqCache.get(key);');
      expect(hydrateSlice).toContain('pos.pqInitialized = true;');
      expect(hydrateSlice).toContain('pos.pqXmssRootHex = cached.xmssRootHex;');
      expect(hydrateSlice).toContain('let changed = false;');
      expect(hydrateSlice).toContain('cached.cachedAtMs');
      expect(hydrateSlice).toContain('CONFIRMED_POS_PQ_CACHE_TTL_MS');
      expect(hydrateSlice).toContain('staleByRotation');
      expect(hydrateSlice).toContain('return changed;');

      const clearStart = appMain.indexOf('function clearPendingPosInitConfirmation(): void');
      const clearEnd = appMain.indexOf('\nfunction hydrateAccountWithConfirmedPqCache', clearStart);
      expect(appMain.slice(clearStart, clearEnd)).toContain('confirmedPosPqCache.clear();');
      expect((appMain.match(/hydrateAccountWithConfirmedPqCache\(state\.account\)/g) ?? []).length).toBeGreaterThanOrEqual(4);

      const fetchStart = appMain.indexOf('async function fetchAccount(): Promise<void>');
      const fetchEnd = appMain.indexOf('\nfunction refreshKytScreening', fetchStart);
      expect(appMain.slice(fetchStart, fetchEnd)).toContain(
        'hydrateAccountWithConfirmedPqCache(state.account);'
      );
      const refreshStart = appMain.indexOf('async function refreshData(): Promise<void>');
      const refreshEnd = appMain.indexOf('\nasync function refreshLivePrices', refreshStart);
      const refreshSlice = appMain.slice(refreshStart, refreshEnd);
      expect(refreshSlice).toContain('hydrateAccountWithConfirmedPqCache(state.account);');
      expect(refreshSlice).toContain('void reconcileAccountPqStateFromChain();');
      const refreshActionIdx = refreshSlice.indexOf('actionRefreshData(');
      const wrapperHydrateIdx = refreshSlice.indexOf(
        'hydrateAccountWithConfirmedPqCache(state.account);',
        refreshActionIdx
      );
      const wrapperRenderIdx = refreshSlice.indexOf(
        'renderFromBackgroundRefresh();',
        wrapperHydrateIdx
      );
      expect(refreshActionIdx).toBeGreaterThan(-1);
      expect(wrapperHydrateIdx).toBeGreaterThan(refreshActionIdx);
      expect(wrapperRenderIdx).toBeGreaterThan(wrapperHydrateIdx);

      const reconcileStart = appMain.indexOf('function reconcileAccountPqStateFromChain(');
      const reconcileEnd = appMain.indexOf('\nfunction notifyPosInitConfirmed', reconcileStart);
      const reconcileSlice = appMain.slice(reconcileStart, reconcileEnd);
      expect(reconcileSlice).toContain('if (patchedAny === true) renderFromBackgroundRefresh();');
      expect(reconcileSlice).not.toContain('render();');

      const pqModalStart = appMain.indexOf('const pqModal = buildPqKeyModalNode();');
      expect(pqModalStart).toBeGreaterThan(-1);
      const pqModalSlice = appMain.slice(pqModalStart, pqModalStart + 500);
      expect(pqModalSlice).toMatch(
        /if \(state\.recoveryModalOpen\) \{\s*pqModal\.setAttribute\('aria-hidden', 'true'\);\s*\(pqModal as HTMLElement & \{ inert\?: boolean \}\)\.inert = true;/
      );
    });
  });

  describe('Wave 3 hardening regressions', () => {
    it('actionReconcileKeystoreFromVault locks the session on foreign key identity and stays sticky', async () => {
      installLocks();
      try {
        const storage = new MemoryStorage();
        const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
        const keyA = await makeKeystore(0x60, 4);
        const keyB = await makeKeystore(0x71, 4);
        await saveAegisPqKeystoreToVaultLocked({
          vault,
          keystore: keyB,
          expectedKeystore: null,
          backupConfirmed: true,
        });
        const passKeyA = await importAegisPqPassphraseKey(PASS);
        const syncLeafTrackerFromKeystore = jest.fn();
        const state: any = {
          unlockedKeystore: keyA,
          unlockedPassphrase: '',
          unlockedPassphraseKey: passKeyA,
          hasStoredKeystore: true,
          ksStatus: '',
          ksStatusKind: 'info',
          vaultPassword: 'stale-session-password',
        };
        const ctx: any = {
          state,
          keystoreVault: vault,
          syncLeafTrackerFromKeystore,
          setLeafTrackerBroken: jest.fn(),
          showToast: jest.fn(),
          rerender: jest.fn(),
          currentNetworkId: () => -3,
        };
        expect(actionReconcileKeystoreFromVault(ctx)).toBeNull();
        expect(state.unlockedKeystore).toBeNull();
        expect(state.unlockedPassphrase).toBe('');
        expect(state.unlockedPassphraseKey).toBeNull();
        expect(state.vaultPassword).toBe('');
        expect(state.ksStatus).toBe(
          'Keystore in browser storage was replaced in another tab; session locked — enter the new key password to unlock.'
        );
        expect(state.ksStatusKind).toBe('error');
        expect(state.hasStoredKeystore).toBe(true);
        expect(syncLeafTrackerFromKeystore).not.toHaveBeenCalled();

        // Sticky: a second reconcile while locked must not re-adopt key B.
        expect(actionReconcileKeystoreFromVault(ctx)).toBeNull();
        expect(state.unlockedKeystore).toBeNull();
        expect(state.unlockedPassphrase).toBe('');
        expect(state.unlockedPassphraseKey).toBeNull();
        expect(syncLeafTrackerFromKeystore).not.toHaveBeenCalled();

        // Same-key unlocked session adopts latest vault counters via tracker sync.
        state.unlockedKeystore = keyB;
        state.unlockedPassphraseKey = passKeyA;
        state.ksStatusKind = 'ok';
        const adopted = actionReconcileKeystoreFromVault(ctx);
        expect(adopted).not.toBeNull();
        expect(adopted!.public.root_hex).toBe(keyB.public.root_hex);
        expect(adopted!.public.slots[0]!.next_leaf).toBe(keyB.public.slots[0]!.next_leaf);
        expect(syncLeafTrackerFromKeystore).toHaveBeenCalledWith(adopted);
      } finally {
        restoreTestNavigator();
      }
    });

    it('resolveAegisPqSignatureMeters and resolveAvailableSigningSlot fail closed on out-of-range, fractional and duplicate slots', () => {
      const outOfRange = {
        public: { slots: [{ slot: 5, capacity: 1024, next_leaf: 0 }] },
      };
      const outMeters = resolveAegisPqSignatureMeters(outOfRange as any, 0);
      expect(outMeters.remaining).toBe(0);
      expect(outMeters.total).toBe(0);
      expect(outMeters.slotRemaining).toBe(0);
      expect(outMeters.slotCapacity).toBe(0);
      expect(resolveAvailableSigningSlot(outOfRange as any, 0)).toBeNull();

      const fractionalNextLeaf = {
        public: { slots: [{ slot: 0, capacity: 1024, next_leaf: 0.9 }] },
      };
      const fracMeters = resolveAegisPqSignatureMeters(fractionalNextLeaf as any, 0);
      expect(fracMeters.remaining).toBe(0);
      expect(fracMeters.total).toBe(0);
      expect(fracMeters.slotRemaining).toBe(0);
      expect(fracMeters.slotCapacity).toBe(0);
      expect(resolveAvailableSigningSlot(fractionalNextLeaf as any, 0)).toBeNull();

      const fractionalCapacity = {
        public: { slots: [{ slot: 0, capacity: 1024.5, next_leaf: 0 }] },
      };
      expect(resolveAegisPqSignatureMeters(fractionalCapacity as any, 0).remaining).toBe(0);
      expect(resolveAvailableSigningSlot(fractionalCapacity as any, 0)).toBeNull();

      const duplicateSlots = {
        public: {
          slots: [
            { slot: 0, capacity: 1024, next_leaf: 0 },
            { slot: 0, capacity: 1024, next_leaf: 0 },
          ],
        },
      };
      const dupMeters = resolveAegisPqSignatureMeters(duplicateSlots as any, 0);
      expect(dupMeters.remaining).toBe(0);
      expect(dupMeters.total).toBe(0);
      expect(dupMeters.slotRemaining).toBe(0);
      expect(dupMeters.slotCapacity).toBe(0);
      expect(
        dupMeters.slots.every((entry) => entry.remaining === 0 && entry.capacity === 0)
      ).toBe(true);
      expect(resolveAvailableSigningSlot(duplicateSlots as any, 0)).toBeNull();
    });

    it('buildPqKeyModal labels a selected-exhausted slot with both states and uses region/alert roles', () => {
      const restore = installMiniDocument();
      try {
        const ksFixture: any = {
          public: {
            root_hex: 'aa'.repeat(32),
            pk_seed_hex: 'bb'.repeat(32),
            fingerprint_sha256: 'cc'.repeat(32),
            height: 12,
            leaf_count: 4096,
            slot_capacity: 1024,
            slots: [
              { slot: 0, capacity: 1024, next_leaf: 1024, bitmap: '0xffffffffffffffff' },
              { slot: 1, capacity: 1024, next_leaf: 12, bitmap: '0x0000000000000fff' },
              { slot: 2, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
              { slot: 3, capacity: 1024, next_leaf: 0, bitmap: '0x0000000000000000' },
            ],
          },
        };
        const base = {
          lang: 'en' as const,
          keystore: ksFixture,
          unlockedKeystore: ksFixture,
          hasStoredKeystore: true,
          selectedSlot: 0,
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
          onSelectSlot: jest.fn(),
        };
        const modal = buildPqKeyModal(base as any) as unknown as MiniEl;
        expect(findById(modal, 'pqSlotBtn-0')!.getAttribute('aria-label')).toBe(
          'Device slot 1: 0 / 1,024 signatures left, active, exhausted'
        );
        expect(findById(modal, 'pqSlotBtn-1')!.getAttribute('aria-label')).toBe(
          'Device slot 2: 1,012 / 1,024 signatures left, available'
        );
        findById(modal, 'pqKeyReplaceBtn')!.click();
        const bar = findById(modal, 'pqKeyReplaceConfirmBar');
        expect(bar).not.toBeNull();
        expect(bar!.getAttribute('role')).toBe('region');
        expect(bar!.getAttribute('aria-label')).toBeTruthy();
        const findWarning = (node: MiniEl): MiniEl | null => {
          if (node.className.split(/\s+/).includes('pq-confirm-warning')) return node;
          for (const child of node.children) {
            const hit = findWarning(child);
            if (hit) return hit;
          }
          return null;
        };
        const warning = findWarning(bar!);
        expect(warning).not.toBeNull();
        expect(warning!.getAttribute('role')).toBe('alert');
      } finally {
        restore();
      }
    });
  });
});
