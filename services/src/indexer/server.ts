import * as http from 'http';
import { ALL_MARKETS, WAD } from '../config/markets';

export interface MarketTelemetry {
  marketId: number;
  name: string;
  colSymbol: string;
  loanSymbol: string;
  lltvPct: number;
  sTotal: string;
  bTotal: string;
  rReserve: string;
  badDebtSocialized: string;
  utilizationPct: number;
  ewmaOutflowWad: string;
  tvlRefEmaWad: string;
  cbGammaPct: number;
  cbUtilizationPct: number; // EWMA outflow as % of cb trigger threshold (gamma * tvlRefEma)
  quarantinedCount: number;
  quarantineAmountLoan: string;
  oracleAgeSec: number;
  haltedInsolvent: boolean;
  paused: boolean;
}

export interface DeviceSlotTelemetry {
  slot: number;
  nextLeaf: number;
  capacity: number;
  remaining: number;
}

export interface UserPositionRecord {
  marketId: number;
  marketName: string;
  colAmount: string;
  supAmount: string;
  debtAmount: string;
  healthFactor: number;
  pendingWdCol: string;
  pendingWdSup: string;
}

export interface UserAccountRecord {
  address: string;
  xmssHeight: number;
  xmssRootHex: string;
  tep911BackupHash: string | null;
  slots: DeviceSlotTelemetry[];
  positions: UserPositionRecord[];
}

export interface AlertItem {
  id: string;
  severity: 'info' | 'warning' | 'critical';
  type:
    | 'CB_WARNING'
    | 'CB_TRIGGERED'
    | 'QUARANTINE_ACTIVE'
    | 'MARKET_HALTED_INSOLVENT'
    | 'ORACLE_STALE';
  marketId: number;
  marketName: string;
  message: string;
  timestamp: number;
}

export interface IndexerState {
  startedAtMs: number;
  epochId: string;
  epochTs: number;
  epochRootHex: string;
  markets: MarketTelemetry[];
  accounts: Record<string, UserAccountRecord>;
}

export function deriveAlerts(state: IndexerState, nowTs = Math.floor(Date.now() / 1000)): AlertItem[] {
  const alerts: AlertItem[] = [];
  for (const m of state.markets) {
    if (m.haltedInsolvent) {
      alerts.push({
        id: `insolvent-${m.marketId}`,
        severity: 'critical',
        type: 'MARKET_HALTED_INSOLVENT',
        marketId: m.marketId,
        marketName: m.name,
        message: `${m.name} halted insolvent (badDebtSocialized=${m.badDebtSocialized}).`,
        timestamp: nowTs,
      });
    }
    if (m.cbUtilizationPct >= 100) {
      alerts.push({
        id: `cb-triggered-${m.marketId}`,
        severity: 'critical',
        type: 'CB_TRIGGERED',
        marketId: m.marketId,
        marketName: m.name,
        message: `${m.name} EWMA circuit breaker triggered (${m.cbUtilizationPct.toFixed(1)}% of threshold). Borrow & large withdraw blocked.`,
        timestamp: nowTs,
      });
    } else if (m.cbUtilizationPct >= 80) {
      alerts.push({
        id: `cb-warn-${m.marketId}`,
        severity: 'warning',
        type: 'CB_WARNING',
        marketId: m.marketId,
        marketName: m.name,
        message: `${m.name} EWMA outflow at ${m.cbUtilizationPct.toFixed(1)}% of circuit breaker limit.`,
        timestamp: nowTs,
      });
    }
    if (m.quarantinedCount > 0) {
      alerts.push({
        id: `quarantine-${m.marketId}`,
        severity: 'warning',
        type: 'QUARANTINE_ACTIVE',
        marketId: m.marketId,
        marketName: m.name,
        message: `${m.name} has ${m.quarantinedCount} quarantined 2PC op(s) totaling ${m.quarantineAmountLoan} ${m.loanSymbol} units.`,
        timestamp: nowTs,
      });
    }
    const oracleAgeSec =
      state.epochTs > 0 && nowTs >= state.epochTs
        ? Math.max(m.oracleAgeSec, nowTs - state.epochTs)
        : m.oracleAgeSec;
    if (oracleAgeSec > 60) {
      alerts.push({
        id: `oracle-stale-${m.marketId}`,
        severity: oracleAgeSec > 120 ? 'critical' : 'warning',
        type: 'ORACLE_STALE',
        marketId: m.marketId,
        marketName: m.name,
        message: `${m.name} oracle epoch age is ${oracleAgeSec}s.`,
        timestamp: nowTs,
      });
    }
  }
  return alerts;
}

export function createEmptyMarketTelemetry(marketId: number): MarketTelemetry {
  const cfg = ALL_MARKETS.find((m) => m.marketId === marketId);
  return {
    marketId,
    name: cfg?.name ?? `Market ${marketId}`,
    colSymbol: cfg?.colSymbol ?? 'COL',
    loanSymbol: cfg?.loanSymbol ?? 'LOAN',
    lltvPct: 0,
    sTotal: '0',
    bTotal: '0',
    rReserve: '0',
    badDebtSocialized: '0',
    utilizationPct: 0,
    ewmaOutflowWad: '0',
    tvlRefEmaWad: '0',
    cbGammaPct: 0,
    cbUtilizationPct: 0,
    quarantinedCount: 0,
    quarantineAmountLoan: '0',
    oracleAgeSec: 0,
    haltedInsolvent: false,
    paused: false,
  };
}

export interface CreateDefaultIndexerStateOptions {
  /** Optional extra market ids (e.g. 3..31) to append as empty telemetry. */
  extraMarketIds?: number[];
}

export function createDefaultIndexerState(
  nowTs = Math.floor(Date.now() / 1000),
  opts: CreateDefaultIndexerStateOptions = {}
): IndexerState {
  const markets: MarketTelemetry[] = ALL_MARKETS.map((cfg) => {
    if (cfg.marketId === 0) {
      return {
        marketId: 0,
        name: cfg.name,
        colSymbol: cfg.colSymbol,
        loanSymbol: cfg.loanSymbol,
        lltvPct: 77,
        sTotal: '2450000000000',
        bTotal: '1820000000000',
        rReserve: '18500000000',
        badDebtSocialized: '0',
        utilizationPct: 74.29,
        ewmaOutflowWad: ((WAD * 12n) / 100n).toString(),
        tvlRefEmaWad: (WAD * 100n).toString(),
        cbGammaPct: 15,
        cbUtilizationPct: 86.4,
        quarantinedCount: 1,
        quarantineAmountLoan: '1250000000',
        oracleAgeSec: 12,
        haltedInsolvent: false,
        paused: false,
      };
    }
    if (cfg.marketId === 1) {
      return {
        marketId: 1,
        name: cfg.name,
        colSymbol: cfg.colSymbol,
        loanSymbol: cfg.loanSymbol,
        lltvPct: 75,
        sTotal: '980000000000',
        bTotal: '710000000000',
        rReserve: '7200000000',
        badDebtSocialized: '0',
        utilizationPct: 72.45,
        ewmaOutflowWad: ((WAD * 4n) / 100n).toString(),
        tvlRefEmaWad: (WAD * 100n).toString(),
        cbGammaPct: 15,
        cbUtilizationPct: 26.7,
        quarantinedCount: 0,
        quarantineAmountLoan: '0',
        oracleAgeSec: 12,
        haltedInsolvent: false,
        paused: false,
      };
    }
    if (cfg.marketId === 2) {
      return {
        marketId: 2,
        name: cfg.name,
        colSymbol: cfg.colSymbol,
        loanSymbol: cfg.loanSymbol,
        lltvPct: 94,
        sTotal: '520000000000000',
        bTotal: '465000000000000',
        rReserve: '2400000000000',
        badDebtSocialized: '0',
        utilizationPct: 89.42,
        ewmaOutflowWad: ((WAD * 6n) / 100n).toString(),
        tvlRefEmaWad: (WAD * 100n).toString(),
        cbGammaPct: 20,
        cbUtilizationPct: 30.0,
        quarantinedCount: 0,
        quarantineAmountLoan: '0',
        oracleAgeSec: 12,
        haltedInsolvent: false,
        paused: false,
      };
    }
    // Unknown market configs keep their own marketId (never silently route to 2).
    return {
      ...createEmptyMarketTelemetry(cfg.marketId),
      name: cfg.name,
      colSymbol: cfg.colSymbol,
      loanSymbol: cfg.loanSymbol,
    };
  });

  const seen = new Set(markets.map((m) => m.marketId));
  for (const id of opts.extraMarketIds ?? []) {
    if (!Number.isInteger(id) || id < 0 || id > 31) continue;
    if (seen.has(id)) continue;
    seen.add(id);
    markets.push(createEmptyMarketTelemetry(id));
  }
  markets.sort((a, b) => a.marketId - b.marketId);

  const sampleAddr = 'UQDemoAegisPQ0000000000000000000000000000000001';
  return {
    startedAtMs: Date.now(),
    epochId: '1042',
    epochTs: nowTs - 12,
    epochRootHex: 'cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51',
    markets,
    accounts: {
      [sampleAddr.toLowerCase()]: {
        address: sampleAddr,
        xmssHeight: 12,
        xmssRootHex: '996995601a9fdca32e4097bee79311f6a3d09093cb20041141ae4c86c7923d35',
        tep911BackupHash: 'a3b9c8d7e6f50123456789abcdef0123456789abcdef0123456789abcdef0123',
        slots: [
          { slot: 0, nextLeaf: 14, capacity: 1024, remaining: 1010 },
          { slot: 1, nextLeaf: 3, capacity: 1024, remaining: 1021 },
          { slot: 2, nextLeaf: 0, capacity: 1024, remaining: 1024 },
          { slot: 3, nextLeaf: 0, capacity: 1024, remaining: 1024 },
        ],
        positions: [
          {
            marketId: 0,
            marketName: 'TON / USDT',
            colAmount: '1500.0',
            supAmount: '250.0',
            debtAmount: '4200.0',
            healthFactor: 1.44,
            pendingWdCol: '0',
            pendingWdSup: '0',
          },
          {
            marketId: 2,
            marketName: 'tsTON / TON',
            colAmount: '500.0',
            supAmount: '0',
            debtAmount: '420.0',
            healthFactor: 1.19,
            pendingWdCol: '0',
            pendingWdSup: '0',
          },
        ],
      },
    },
  };
}

const MAX_URL_LENGTH = 2048;
const MAX_ADDRESS_LENGTH = 128;
const SAFE_ADDRESS_RE = /^[A-Za-z0-9:_-]+$/;

function getAllowedCorsOrigin(): string {
  return process.env.CORS_ORIGIN ?? 'https://aegis-api.example.com';
}

function writeJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  corsOrigin: string
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': corsOrigin,
    Vary: 'Origin',
  });
  res.end(payload);
}

export function createIndexerServer(
  state: IndexerState = createDefaultIndexerState(),
  opts: { corsOrigin?: string } = {}
): http.Server {
  const corsOrigin = opts.corsOrigin ?? getAllowedCorsOrigin();
  const sendJson = (res: http.ServerResponse, statusCode: number, body: unknown): void =>
    writeJson(res, statusCode, body, corsOrigin);
  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    const rawUrl = req.url ?? '/';
    if (rawUrl.length > MAX_URL_LENGTH) {
      sendJson(res, 414, { error: 'uri_too_long' });
      return;
    }
    const pathname = rawUrl.split('?')[0];

    if (method !== 'GET') {
      sendJson(res, 405, { error: 'method_not_allowed' });
      return;
    }

    if (pathname === '/health') {
      sendJson(res, 200, {
        status: 'ok',
        uptimeSec: Math.floor((Date.now() - state.startedAtMs) / 1000),
        pqTlsRecommended: 'X25519MLKEM768',
        marketsCount: state.markets.length,
        epochId: state.epochId,
        epochTs: state.epochTs,
        epochRootHex: state.epochRootHex,
      });
      return;
    }

    if (pathname === '/markets') {
      sendJson(res, 200, {
        epochId: state.epochId,
        epochTs: state.epochTs,
        epochRootHex: state.epochRootHex,
        markets: state.markets,
      });
      return;
    }

    if (pathname.startsWith('/positions/')) {
      let addr: string;
      try {
        addr = decodeURIComponent(pathname.slice('/positions/'.length)).trim();
      } catch {
        sendJson(res, 400, { error: 'invalid_encoding' });
        return;
      }
      if (!addr || addr.length > MAX_ADDRESS_LENGTH || !SAFE_ADDRESS_RE.test(addr)) {
        sendJson(res, 400, { error: 'invalid_address' });
        return;
      }
      const key = addr.toLowerCase();
      if (!Object.hasOwn(state.accounts, key)) {
        sendJson(res, 404, { error: 'position_not_found', address: addr });
        return;
      }
      sendJson(res, 200, state.accounts[key]);
      return;
    }

    if (pathname === '/alerts') {
      const alerts = deriveAlerts(state);
      sendJson(res, 200, {
        count: alerts.length,
        alerts,
      });
      return;
    }

    sendJson(res, 404, { error: 'not_found' });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT ?? '8080');
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid PORT: ${process.env.PORT}`);
  }
  const host = process.env.HOST ?? '127.0.0.1';
  const server = createIndexerServer();
  server.listen(port, host, () => {
    console.log(`[aegis-indexer] listening on ${host}:${port}`);
  });
}
