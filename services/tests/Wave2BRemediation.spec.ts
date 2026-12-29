import * as fs from 'fs';
import * as path from 'path';
import { Address, beginCell, Cell } from '@ton/core';
import {
  DEMO_MARKETS,
  parseOracleDualProofResponse,
  parseUserPositionRecord,
  type MarketTelemetry,
  type OracleDualProof,
} from '../src/tma/src/apiClient';
import {
  buildMigrationStep1ExitTx,
  buildMigrationStep2DepositTx,
  type MigrationDraftSnapshot,
} from '../src/tma/src/migrationPanel';
import {
  actionMigrationTonConnectSend,
  type SettingsPanelsContext,
} from '../src/tma/src/app/settingsPanels';
import {
  validateOracleProofFreshness,
  type TradeViewContext,
} from '../src/tma/src/app/tradeView';
import {
  buildPosRotateRootTx,
  buildTransaction,
  type WotsSignatureInput,
} from '../src/tma/src/txBuilder';
import { PolicyEngine, type LiquidationCandidate } from '../src/liquidator/policyEngine';
import {
  buildLiquidateForwardPayload,
  buildOracleUpdateEpoch,
  packAddressListCell,
} from '../src/ton/tonRpc';

const tmaRoot = path.resolve(__dirname, '../src/tma');
const mainSrc = fs.readFileSync(path.join(tmaRoot, 'src/main.ts'), 'utf8');
const settingsSrc = fs.readFileSync(path.join(tmaRoot, 'src/app/settingsPanels.ts'), 'utf8');
const tradeSrc = fs.readFileSync(path.join(tmaRoot, 'src/app/tradeView.ts'), 'utf8');
const appMainSrc = fs.readFileSync(path.join(tmaRoot, 'src/appMain.ts'), 'utf8');
const migrationSrc = fs.readFileSync(path.join(tmaRoot, 'src/migrationPanel.ts'), 'utf8');

const WAD = 1_000_000_000_000_000_000n;
const ownerAddr = new Address(0, Buffer.from('55'.repeat(32), 'hex'));
const recipientAddr = new Address(0, Buffer.from('56'.repeat(32), 'hex'));
const v1PoolAddr = new Address(0, Buffer.from('61'.repeat(32), 'hex'));
const v2PoolAddr = new Address(0, Buffer.from('62'.repeat(32), 'hex'));
const v1PosAddr = new Address(0, Buffer.from('63'.repeat(32), 'hex'));

function makeSig(
  leafIdx: number,
  validUntil: number,
  height = 12
): WotsSignatureInput {
  return {
    counter: 3,
    leafIdx,
    validUntil,
    chains: Array.from({ length: 136 }, (_, i) => new Uint8Array(32).fill((i + 1) & 0xff)),
    authPath: Array.from({ length: height }, (_, i) => new Uint8Array(32).fill((i + 7) & 0xff)),
  };
}

describe('Wave 2B security/parity remediation', () => {
  it('W1C F-01: main keystore overwrite requires explicit confirmation + backup/active warning', () => {
    expect(mainSrc).toContain('confirmOverwriteKeystore');
    expect(mainSrc).toContain('confirmOverwriteImport');
    expect(mainSrc).toContain('btn-keystore-create-confirm');
    expect(mainSrc).toContain('btn-keystore-import-confirm');
    expect(mainSrc).toContain('keystore-overwrite-warning');
    expect(mainSrc).toContain('keystoreOverwriteWarningText');
    expect(mainSrc).toContain('backed it up first');
    expect(mainSrc).toContain('active positions');
    expect(mainSrc).not.toContain('allowReplace: existing !== null');
    expect(mainSrc.match(/allowReplace: overwriteConfirmed/g)?.length ?? 0).toBeGreaterThanOrEqual(2);
    expect(mainSrc).toContain('Confirm overwrite');
  });

  it('W1C F-02: main enforces live placeholder rejection everywhere + liveMode verification', () => {
    expect(mainSrc).toContain('isPlaceholderAddress');
    expect(mainSrc).toMatch(/isPlaceholderAddress,\s*\n/);
    const slice = (startMarker: string, endMarker: string) => {
      const start = mainSrc.indexOf(startMarker);
      const end = mainSrc.indexOf(endMarker, start);
      expect(start).toBeGreaterThan(-1);
      expect(end).toBeGreaterThan(start);
      return mainSrc.slice(start, end);
    };
    expect(slice('async function handleBuild(): Promise<void>', 'async function handleSignAndBuild')).toContain(
      'isPlaceholderAddress'
    );
    expect(
      slice('async function handleSignAndBuild(): Promise<void>', 'async function handleClaimRefund')
    ).toContain('isPlaceholderAddress');
    expect(
      slice('async function handleTonConnectSend(): Promise<void>', 'function bytesToHexLowerLocal')
    ).toContain('isPlaceholderAddress');
    expect(
      slice('function resolveTonConnectDestination', 'async function handleTonConnectSend')
    ).toContain('isPlaceholderAddress');
    const migSend = slice(
      'async function handleMigrationTonConnectSend',
      'function buildMigrationSectionElement'
    );
    expect(migSend).toContain('isPlaceholderAddress');
    expect(migSend).toContain('wtonMasterAddress');
    const migStep2 = slice(
      'async function handleBuildMigrationStep2',
      'async function handleMigrationTonConnectSend'
    );
    expect(migStep2).toContain('verifyRegistryMarket(market, { liveMode })');
  });

  it('W1C F-03/F-04: migration draft snapshots, invalidation, owner + KYT actors + send-time recheck', async () => {
    expect(migrationSrc).toContain('draftSnapshot');
    const settingsOnAmount = settingsSrc.slice(
      settingsSrc.indexOf('onStep1AmountInput: (value) => {'),
      settingsSrc.indexOf('onBuildStep1:', settingsSrc.indexOf('onStep1AmountInput: (value) => {'))
    );
    expect(settingsOnAmount).toContain('state.migrationStep1 = null');
    expect(settingsOnAmount).toContain('state.migrationStep1Sent = false');
    expect(settingsOnAmount).toContain('state.migrationError = null');
    expect(tradeSrc).toContain('ctx.state.migrationStep1 = null;');
    expect(tradeSrc).toContain('ctx.state.migrationStep1Sent = false;');
    expect(mainSrc).toContain('state.migrationStep1Sent = false;');
    expect(settingsSrc).toContain(
      'result.tx.owner.toRawString().toLowerCase() !== owner.toLowerCase()'
    );
    expect(settingsSrc).toContain('const actorOwner = result.tx.owner.toRawString();');
    expect(settingsSrc).toContain('const actorRecipient = result.tx.recipient.toRawString();');

    const nowSec = Math.floor(Date.now() / 1000);
    const deadline = nowSec + 3600;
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
      recipient: '',
      owner: ownerAddr.toRawString(),
    };
    const built = buildMigrationStep1ExitTx({
      registryMarket: market as any,
      asset: 'repay',
      opId: 7n,
      amount: 100_000_000n,
      owner: ownerAddr,
      recipient: recipientAddr,
      draftSnapshot: snapshot,
      liveMode: true,
      nowSec,
    });
    expect(built.draftSnapshot).toEqual(snapshot);
    expect(built.tx.owner.toRawString()).toBe(ownerAddr.toRawString());

    const makeCtx = (overrides: {
      result?: typeof built;
      state?: Record<string, unknown>;
      owner?: string;
      send?: jest.Mock;
      kytActors?: string[][];
    } = {}) => {
      const send = overrides.send ?? jest.fn(async () => ({}));
      const kytActors = overrides.kytActors ?? [];
      const result = overrides.result ?? built;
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
        migrationStep1: result,
        migrationStep2: null,
        migrationStep1Asset: 'repay',
        migrationStep1Amount: '100',
        migrationStep2Asset: 'col',
        migrationStep2Amount: '100',
        migrationError: null,
        migrationStep1Sent: false,
        migrationStep2Sent: false,
        recipientInput: '',
        walletNotice: null,
        ...(overrides.state ?? {}),
      };
      const ctx: any = {
        state,
        tr: (_ru: string, en: string) => en,
        rerender: jest.fn(),
        showToast: jest.fn(),
        walletAddressRaw: () => overrides.owner ?? ownerAddr.toRawString(),
        walletMode: 'tonconnect',
        walletSendTransaction: send,
        walletConnectedChain: () => '-3',
        currentNetworkId: () => -3,
        resolveTonConnectDestination: () => ({ address: v1PoolAddr, error: null }),
        runKytScreenedAction: async (actors: string[], _label: string, action: any) => {
          kytActors.push(actors);
          return { allowed: true, screening: {} as any, result: await action() };
        },
      };
      return { ctx: ctx as SettingsPanelsContext, state, send, kytActors };
    };

    {
      const h = makeCtx();
      await actionMigrationTonConnectSend(h.ctx, 'step1');
      expect(h.send).toHaveBeenCalledTimes(1);
      expect(h.state.migrationStep1Sent).toBe(true);
      expect(h.kytActors[0]).toEqual([ownerAddr.toRawString(), recipientAddr.toRawString()]);
    }
    {
      const h = makeCtx();
      h.state.migrationStep1Amount = '101';
      await actionMigrationTonConnectSend(h.ctx, 'step1');
      expect(h.send).not.toHaveBeenCalled();
      expect(h.state.migrationError).toMatch(/changed|draft|изменился/i);
    }
    {
      const h = makeCtx({ owner: recipientAddr.toRawString() });
      await actionMigrationTonConnectSend(h.ctx, 'step1');
      expect(h.send).not.toHaveBeenCalled();
      expect(h.state.migrationError).toMatch(/different wallet|другого кошелька/i);
    }
    {
      const expired = {
        ...built,
        verified: { ...built.verified, migrationDeadline: Math.floor(Date.now() / 1000) - 1 },
      };
      const h = makeCtx({ result: expired });
      await actionMigrationTonConnectSend(h.ctx, 'step1');
      expect(h.send).not.toHaveBeenCalled();
      expect(h.state.migrationError).toMatch(/deadline|срок/i);
    }
  });

  it('W1C F-05/F-06/F-07/F-10: wallet generation, stale send state, password memory, timers/history guards', () => {
    expect(mainSrc).toContain('walletAdapter.onWalletChange');
    expect(mainSrc).toContain('walletGeneration');
    const fetchStart = mainSrc.indexOf('async function fetchAccount');
    const fetchEnd = mainSrc.indexOf('// KYT screening gate', fetchStart);
    const fetchFn = mainSrc.slice(fetchStart, fetchEnd);
    expect(fetchFn).toContain('generation !== walletGeneration');
    expect(fetchFn).toContain('state.client !== client');
    expect(fetchFn).toContain('walletAdapter.address?.raw');
    const walletStart = mainSrc.indexOf('function subscribeWalletChanges');
    const walletListener = mainSrc.slice(
      walletStart,
      mainSrc.indexOf('\nfunction ', walletStart + 10)
    );
    expect(walletListener).toContain('state.account = null');
    expect(walletListener).toContain('state.kytScreening = null');
    expect(walletListener).toContain('state.walletBalances = null');
    expect(walletListener).toContain('state.built = null');
    expect(walletListener).toContain('walletGeneration += 1');

    const sendFn = mainSrc.slice(
      mainSrc.indexOf('async function handleTonConnectSend'),
      mainSrc.indexOf('function bytesToHexLowerLocal')
    );
    expect(sendFn).toContain('state.pendingTradeTx =');
    expect(sendFn).toContain('state.lastTxSent = true');
    expect(sendFn).toContain('state.built = null');
    expect(sendFn).toContain('isPendingTradeTxDuplicateFor');
    expect(mainSrc).toContain('step1Sent: state.migrationStep1Sent === true');
    expect(mainSrc).toContain('step2Sent: state.migrationStep2Sent === true');
    expect(settingsSrc).toContain('state.migrationStep1Sent = true');

    expect(mainSrc).not.toContain('vaultPassword');
    const pwReader = mainSrc.slice(
      mainSrc.indexOf('function readVaultPasswordAndRun'),
      mainSrc.indexOf('function keystoreOverwriteWarningText')
    );
    expect(pwReader).toContain("const input = document.getElementById('keystore-password')");
    expect(pwReader.indexOf('input.value = \'\'')).toBeLessThan(
      pwReader.indexOf('Promise.resolve(action(pw))')
    );

    expect(mainSrc).toContain('shaderHandle.destroy()');
    expect(mainSrc).toContain('clearInterval(dataRefreshTimer)');
    expect(mainSrc).toContain('clearInterval(livePricesTimer)');
    expect(tradeSrc).toContain('livePriceHistoryGeneration');
    expect(tradeSrc).toContain('livePriceHistoryGeneration === requestGen');
    expect(appMainSrc).toContain('sparklineHistoryGeneration');
    expect(appMainSrc).toContain('realPoolHistoryGeneration');
    expect(appMainSrc).toContain('resetSparklineHistoryCache()');
  });

  it('W1C F-08: migration builders/actions fail closed after deadline', async () => {
    const marketPast = {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: v2PoolAddr.toRawString(),
      activeCodeHash: '9c'.repeat(32),
      sunsetVersion: 1,
      sunsetPoolAddr: v1PoolAddr.toRawString(),
      migrationDeadline: 1_000,
    };
    expect(() =>
      buildMigrationStep1ExitTx({
        registryMarket: marketPast as any,
        asset: 'repay',
        opId: 1n,
        amount: 1n,
        owner: ownerAddr,
        liveMode: true,
        nowSec: 1_000,
      })
    ).toThrow(/deadline/i);
    expect(() =>
      buildMigrationStep2DepositTx({
        registryMarket: marketPast as any,
        asset: 'sup',
        opId: 1n,
        amount: 1n,
        owner: ownerAddr,
        liveMode: true,
        nowSec: 1_000,
      })
    ).toThrow(/deadline/i);
    const marketNoDeadline = { ...marketPast, migrationDeadline: 0 };
    expect(() =>
      buildMigrationStep1ExitTx({
        registryMarket: marketNoDeadline as any,
        asset: 'repay',
        opId: 1n,
        amount: 1n,
        owner: ownerAddr,
        liveMode: true,
        nowSec: 5_000,
      })
    ).not.toThrow();
    expect(settingsSrc).toContain('verified.migrationDeadline > 0');
    expect(settingsSrc).toContain('Migration deadline has passed — send is blocked.');
    expect(mainSrc).toContain('isMigrationDeadlineExpired');
  });

  it('W1C F-09: every validateActionPreSign call passes hasDebt/exitIsCol/pricesFresh/priceGuardError', () => {
    for (const source of [mainSrc, settingsSrc, tradeSrc]) {
      const calls = source.split('validateActionPreSign({').slice(1);
      expect(calls.length).toBeGreaterThan(0);
      for (const call of calls) {
        const body = call.slice(0, call.indexOf('});'));
        expect(body).toContain('hasDebt');
        expect(body).toContain('exitIsCol');
        expect(body).toContain('pricesFresh');
        expect(body).toContain('priceGuardError');
      }
    }
  });

  it('W1C I-01: parseUserPositionRecord canonicalizes Basechain positionAddress and rejects masterchain', () => {
    const friendly = ownerAddr.toString({ bounceable: true, urlSafe: true });
    const base = {
      marketId: 0,
      marketName: 'TON / USDT',
      colAmount: '1',
      supAmount: '0',
      debtAmount: '0',
      healthFactor: 2,
      pendingWdCol: '0',
      pendingWdSup: '0',
    };
    expect(parseUserPositionRecord({ ...base, positionAddress: friendly }).positionAddress).toBe(
      ownerAddr.toRawString()
    );
    expect(parseUserPositionRecord({ ...base, positionAddress: '' }).positionAddress).toBe('');
    expect(() =>
      parseUserPositionRecord({
        ...base,
        positionAddress: `-1:${'55'.repeat(32)}`,
      })
    ).toThrow(/Basechain|wc=0|positionAddress/i);
  });

  it('W1B A1: zombie cleanup flag relaxes zero seize/profit only in zombie branch with separate + global budget', () => {
    const nowTs = 1_800_000_000;
    const owner = (i: number): string => `0:${i.toString(16).padStart(64, '0')}`;
    const base = (ownerAddress: string): LiquidationCandidate => ({
      marketId: 0,
      owner: ownerAddress,
      healthFactorWad: WAD / 2n,
      oracleAgeSec: 5,
      maxOracleAgeSec: 120,
      relativeSpreadWad: 1_000_000_000_000_000n,
      maxRelativeSpreadWad: 20_000_000_000_000_000n,
      debtAmt: 1_000n,
      seizeAmt: 100n,
      expectedProfitUsdWad: 3n * WAD,
      gasCostUsdWad: 10n,
      marketHaltedInsolvent: false,
      nowTs,
    });
    const engine = new PolicyEngine({
      minMarginUsdWad: WAD,
      cooldownSec: 0,
      maxGlobalTxPerMinute: 1,
      maxZombieCleanupTxPerMinute: 1,
      zombieCleanupEnabled: true,
    });
    const normalZeroSeize = engine.evaluate({ ...base(owner(1)), seizeAmt: 0n });
    expect(normalZeroSeize.allow).toBe(false);
    expect(normalZeroSeize.reasons).toContain('ERR_ZERO_SEIZE_VALUE');
    const normalZeroShares = engine.evaluate({
      ...base(owner(2)),
      seizeShares: 0n,
      minSeize: 0n,
    });
    expect(normalZeroShares.allow).toBe(false);
    expect(normalZeroShares.reasons).toContain('ERR_ZERO_SEIZE_VALUE');
    const normalZeroProfit = engine.evaluate({
      ...base(owner(3)),
      expectedProfitUsdWad: 0n,
      gasCostUsdWad: 0n,
    });
    expect(normalZeroProfit.allow).toBe(false);
    expect(normalZeroProfit.reasons).toContain('ERR_UNPROFITABLE');

    const zombie: LiquidationCandidate = {
      ...base(owner(10)),
      isZombie: true,
      repayAmount: 1n,
      seizeAmt: 0n,
      seizeShares: 0n,
      minSeize: 0n,
      expectedProfitUsdWad: 0n,
      gasCostUsdWad: 0n,
    };
    const firstZombie = engine.evaluate(zombie, true);
    expect(firstZombie.allow).toBe(true);
    const secondZombie = engine.evaluate({ ...zombie, owner: owner(11) }, false);
    expect(secondZombie.reasons).toContain('ERR_ZOMBIE_CLEANUP_BUDGET');
    expect(secondZombie.reasons).toContain('ERR_GLOBAL_RATE_LIMIT');
    // Zombie cleanup now consumes the shared global 60s rate budget too.
    expect(engine.evaluate(base(owner(12)), false).reasons).toContain(
      'ERR_GLOBAL_RATE_LIMIT'
    );

    const disabled = new PolicyEngine({
      minMarginUsdWad: WAD,
      cooldownSec: 0,
      maxGlobalTxPerMinute: 10,
      zombieCleanupEnabled: false,
    });
    expect(disabled.evaluate({ ...zombie, owner: owner(13) }, false).reasons).toContain(
      'ERR_ZOMBIE_CLEANUP_DISABLED'
    );
  });

  it('W1B A4+A10: 64-bit opId/newEpoch bigint precision and Basechain-only address lists', () => {
    const maxU64 = (1n << 64n) - 1n;
    const sig = makeSig(0, 2_000_000_000);
    const root = Buffer.from('ab'.repeat(32), 'hex');
    const built = buildOracleUpdateEpoch({
      opId: maxU64,
      newEpoch: maxU64,
      epochTs: 1_700_000_000,
      epochPriceRoot: root,
      sigs: [
        {
          signerId: 1,
          signature: {
            leafIdx: 0,
            validUntil: 2_000_000_000,
            counter: 0,
            chains: Array.from({ length: 136 }, () => Buffer.alloc(32, 1)),
            authPath: [Buffer.alloc(32, 2), Buffer.alloc(32, 3)],
          },
        },
      ],
      inlinePools: [ownerAddr],
    });
    const slice = built.body.beginParse();
    expect(slice.loadUint(32)).toBe(0xae400001);
    expect(slice.loadUintBig(64)).toBe(maxU64);
    expect(slice.loadUintBig(64)).toBe(maxU64);

    const payload = buildLiquidateForwardPayload({
      opId: maxU64,
      targetOwner: recipientAddr,
      minSeize: 0n,
      oracleDualProof: beginCell().endCell(),
    });
    const ps = payload.beginParse();
    expect(ps.loadUint(8)).toBe(0x04);
    expect(ps.loadUintBig(64)).toBe(maxU64);

    const master = new Address(-1, Buffer.from('55'.repeat(32), 'hex'));
    expect(() => packAddressListCell([master])).toThrow(/Basechain|workchain 0/);
    expect(() => packAddressListCell([ownerAddr])).not.toThrow();
    expect(() =>
      buildLiquidateForwardPayload({
        opId: 1n,
        targetOwner: master,
        minSeize: 0n,
        oracleDualProof: beginCell().endCell(),
      })
    ).toThrow(/Basechain|workchain 0/);
  });

  describe('W1B A6: oracle dual-proof feed/cell/time/spread validation', () => {
    const makeProofCell = (
      feedId: number,
      priceWad: bigint,
      sigmaWad: bigint,
      sampleTs: number,
      steps = 0
    ): Cell => {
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
          const path = beginCell().storeUint(chunks[c], 8);
          for (let i = 0; i < chunks[c]; i++) {
            path.storeBit(i % 2 === 0);
            path.storeBuffer(Buffer.alloc(32, i + c + 1));
          }
          if (pathCell) path.storeRef(pathCell);
          pathCell = path.endCell();
        }
        b.storeRef(pathCell!);
      }
      return b.endCell();
    };
    const makeDual = (
      col: { feedId: number; priceWad: bigint; sigmaWad: bigint; sampleTs: number },
      loan: { feedId: number; priceWad: bigint; sigmaWad: bigint; sampleTs: number }
    ): Cell =>
      beginCell()
        .storeRef(
          makeProofCell(col.feedId, col.priceWad, col.sigmaWad, col.sampleTs)
        )
        .storeRef(
          makeProofCell(loan.feedId, loan.priceWad, loan.sigmaWad, loan.sampleTs)
        )
        .endCell();

    const nowSec = Math.floor(Date.now() / 1000);
    const validProofJson = (overrides: Record<string, unknown> = {}) => {
      const sampleTs = Number(overrides.sampleTs ?? nowSec - 2);
      const colFeedId = Number(overrides.colFeedId ?? 0);
      const loanFeedId = Number(overrides.loanFeedId ?? 1);
      const colPrice = BigInt(String(overrides.colPriceWad ?? '5000000000000000000'));
      const loanPrice = BigInt(String(overrides.loanPriceWad ?? '1000000000000000000'));
      const dual =
        overrides.dualProofCell ??
        makeDual(
          {
            feedId: colFeedId,
            priceWad: colPrice,
            sigmaWad: WAD / 100n,
            sampleTs,
          },
          {
            feedId: loanFeedId,
            priceWad: loanPrice,
            sigmaWad: WAD / 1000n,
            sampleTs,
          }
        );
      return {
        marketId: 0,
        epochId: '1',
        epochRootHex: 'aa'.repeat(32),
        colFeedId,
        loanFeedId,
        colPriceWad: '5000000000000000000',
        loanPriceWad: '1000000000000000000',
        sampleTs,
        dualProofBocBase64: (dual as Cell).toBoc().toString('base64'),
        ...overrides,
      };
    };

    it('parses valid proofs (including distinct col/loan sampleTs + multi-chunk paths) and rejects invalid feeds/cells', () => {
      const validJson = validProofJson();
      const parsed = parseOracleDualProofResponse(0, validJson);
      expect(parsed.dualProofCell.refs.length).toBe(2);

      const withPath = beginCell()
        .storeRef(makeProofCell(0, 5n * WAD, WAD / 100n, nowSec - 2, 4))
        .storeRef(makeProofCell(1, WAD, WAD / 1000n, nowSec - 2, 2))
        .endCell();
      expect(
        parseOracleDualProofResponse(
          0,
          validProofJson({
            sampleTs: nowSec - 2,
            dualProofBocBase64: withPath.toBoc().toString('base64'),
          })
        ).dualProofCell.refs.length
      ).toBe(2);

      const distinctDual = makeDual(
        { feedId: 0, priceWad: 5n * WAD, sigmaWad: WAD / 100n, sampleTs: nowSec - 5 },
        { feedId: 1, priceWad: WAD, sigmaWad: WAD / 1000n, sampleTs: nowSec - 2 }
      );
      expect(
        parseOracleDualProofResponse(
          0,
          validProofJson({
            sampleTs: nowSec - 2,
            dualProofBocBase64: distinctDual.toBoc().toString('base64'),
          })
        ).sampleTs
      ).toBe(nowSec - 2);

      expect(() => parseOracleDualProofResponse(0, validProofJson({ colFeedId: 2 }))).toThrow(
        /feed|market/i
      );
      expect(() => parseOracleDualProofResponse(1, validProofJson())).toThrow(/marketId/);
      expect(() =>
        parseOracleDualProofResponse(
          0,
          validProofJson({ dualProofBocBase64: beginCell().endCell().toBoc().toString('base64') })
        )
      ).toThrow(/dualProof|structure/i);
    });

    it('validateOracleProofFreshness rejects wrong feeds/cells, future/epoch skew, staleness and spread', () => {
      const market = DEMO_MARKETS[0] as MarketTelemetry;
      const ctx = {
        state: {
          mode: 'testnet',
          health: { epochId: '1', epochRootHex: 'aa'.repeat(32), epochTs: nowSec - 2 },
        },
        tr: (_ru: string, en: string) => en,
      } as unknown as TradeViewContext;
      const proofFor = (opts: {
        sampleTs?: number;
        colFeedId?: number;
        loanFeedId?: number;
        sigmaWad?: bigint;
        dual?: Cell;
        epochRootHex?: string;
        epochId?: string;
      } = {}): OracleDualProof => {
        const sampleTs = opts.sampleTs ?? nowSec - 2;
        const colFeedId = opts.colFeedId ?? 0;
        const loanFeedId = opts.loanFeedId ?? 1;
        const dual =
          opts.dual ??
          makeDual(
            {
              feedId: colFeedId,
              priceWad: 5n * WAD,
              sigmaWad: opts.sigmaWad ?? WAD / 100n,
              sampleTs,
            },
            {
              feedId: loanFeedId,
              priceWad: WAD,
              sigmaWad: WAD / 1000n,
              sampleTs,
            }
          );
        return {
          marketId: 0,
          epochId: opts.epochId ?? '1',
          epochRootHex: opts.epochRootHex ?? 'aa'.repeat(32),
          colFeedId,
          loanFeedId,
          colPriceWad: (5n * WAD).toString(),
          loanPriceWad: WAD.toString(),
          sampleTs,
          dualProofBocBase64: dual.toBoc().toString('base64'),
          dualProofCell: dual,
        };
      };
      const check = (proof: OracleDualProof, at = nowSec) =>
        validateOracleProofFreshness(ctx, market, proof, 'borrow', false, at);

      expect(check(proofFor())).toBeNull();
      expect(check(proofFor({ epochId: '2' }))).toMatch(/epoch|эпох/i);
      expect(check(proofFor({ epochRootHex: 'bb'.repeat(32) }))).toMatch(/root|корень/i);
      expect(check(proofFor({ colFeedId: 2 }))).toMatch(/feed/i);
      expect(check(proofFor({ dual: beginCell().endCell() }))).toMatch(/invalid|structure|proof/i);
      expect(check(proofFor({ sampleTs: nowSec + 31 }))).toMatch(/future|будущ/i);
      expect(check(proofFor({ sampleTs: nowSec - 70 }))).toMatch(/stale|устаре/i);
      expect(check(proofFor({ sigmaWad: WAD / 2n }))).toMatch(/spread|bound|спред/i);

      const shortEpochCtx = {
        state: {
          mode: 'testnet',
          health: { epochId: '1', epochRootHex: 'aa'.repeat(32), epochTs: nowSec - 100 },
        },
        tr: (_ru: string, en: string) => en,
      } as unknown as TradeViewContext;
      expect(
        validateOracleProofFreshness(
          shortEpochCtx,
          market,
          proofFor({ sampleTs: nowSec - 94 }),
          'borrow',
          false,
          nowSec
        )
      ).toMatch(/future|будущ/i);
    });
  });

  it('W1B A12: signature metadata bound to tx fields and rotate-root metadata consistency', () => {
    const validUntil = Math.floor(Date.now() / 1000) + 600;
    const base = {
      marketId: 0,
      action: 'withdraw_sup' as const,
      opId: 5n,
      amount: 100n,
      shares: 100n,
      owner: ownerAddr,
      recipient: recipientAddr,
      userPositionAddress: v1PosAddr,
      leafIdx: 5,
      validUntil,
      signature: makeSig(5, validUntil),
    };
    expect(() => buildTransaction(base)).not.toThrow();
    expect(() =>
      buildTransaction({ ...base, signature: makeSig(6, validUntil) })
    ).toThrow(/leafIdx/);
    expect(() =>
      buildTransaction({ ...base, signature: makeSig(5, validUntil + 1) })
    ).toThrow(/validUntil/);

    const sigCell = beginCell().storeUint(0xdeadbeef, 32).endCell();
    const rotateParams = {
      userPositionAddress: v1PosAddr,
      currentXmssRootHex: 'aa'.repeat(32),
      currentPkSeedHex: 'bb'.repeat(32),
      opId: 9n,
      newXmssRootHex: 'cc'.repeat(32),
      newPkSeedHex: 'dd'.repeat(32),
      newHeight: 12,
      leafIdx: 5,
      validUntil,
      sigCell,
    };
    expect(() => buildPosRotateRootTx(rotateParams)).not.toThrow();
    expect(() =>
      buildPosRotateRootTx({
        ...rotateParams,
        metadata: { newXmssRootHex: 'ee'.repeat(32) },
      })
    ).toThrow(/newXmssRootHex/);
    expect(() =>
      buildPosRotateRootTx({ ...rotateParams, metadata: { leafIdx: 6 } })
    ).toThrow(/leafIdx/);
    expect(() =>
      buildPosRotateRootTx({ ...rotateParams, signatureMetadata: { validUntil: validUntil + 1 } })
    ).toThrow(/validUntil/);
    expect(() =>
      buildPosRotateRootTx({ ...rotateParams, currentPkSeedHex: 'dd'.repeat(32) })
    ).toThrow(/differ/i);
    expect(() =>
      buildPosRotateRootTx({ ...rotateParams, sigCell: beginCell().endCell() })
    ).toThrow(/empty/i);
  });
});
