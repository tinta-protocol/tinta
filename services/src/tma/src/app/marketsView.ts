/**
 * Markets view for the standalone Aegis Exchange App.
 *
 * Renders the portfolio strip, filter/search toolbar, 7-column sortable
 * isolated-markets table (with 7-day trend sparkline canvases and mobile
 * `data-label` cards) and the 7-day sparkline painter.
 */

import {
  resolveMarketColDecimals,
  resolveMarketLoanDecimals,
  type MarketMetrics,
  type MarketTelemetry,
  type ProtocolRegistryResponse,
  type UserAccountRecord,
  type UserPositionRecord,
} from '../apiClient';
import { hasUpgradeAvailable } from '../migrationPanel';
import { drawMiniSparkline } from '../poolChart';
import type { LiveMarketPricesSnapshot, LivePriceHistoryResult } from '../livePrices';
import { buildTokenPairIcon } from '../tokenIcons';
import { el, button, buildArrowSvg } from './dom';
import {
  isIndexerUnavailable,
} from '../registryStatus';
import {
  buildRegistryPreviewNotice,
} from './registryNotice';
import {
  displayPairLabel,
  displayTokenSymbol,
  parseIndexedUnits,
  unitsToNumber,
} from './format';
import type { UiLang } from './i18n';
import {
  badge,
  formatHfNumber,
  formatUsd,
  formatUnitsCompact,
  marketHumanSubtitle,
  progressBar,
  resolveLiveTokenPriceUsd,
} from './tradeView';

export type MarketSortKey = 'symbol' | 'tvl' | 'supplyApy' | 'borrowApy' | 'maxLtv' | 'util';

export interface MarketsViewState {
  lang: UiLang;
  selectedMarketId: number;
  marketFilter: string;
  marketSearch: string;
  marketSortKey: MarketSortKey;
  marketSortDir: 1 | -1;
  account: UserAccountRecord | null;
  accountError: string | null;
  livePrices: LiveMarketPricesSnapshot | null;
  livePriceHistory: Record<string, LivePriceHistoryResult>;
  mode: 'mainnet' | 'testnet' | 'demo';
  demoSimulateUpgrade: boolean;
  registry: ProtocolRegistryResponse | null;
  registryConfigured?: boolean | null;
  dataError?: string | null;
  healthState?: string | null;
  sessionFlowsUsd: Record<number, number>;
}

export interface MarketsViewContext {
  state: MarketsViewState;
  t(key: string): string;
  tr(ru: string, en: string): string;
  sortedMarkets(): MarketTelemetry[];
  currentMarket(): MarketTelemetry | null;
  currentMetrics(market: MarketTelemetry): MarketMetrics;
  resolveActivePositionRecord(marketId: number): UserPositionRecord | null;
  liveHfValue(market: MarketTelemetry): number | null;
  walletConnected?(): boolean;
  ensureSparklineHistory?(marketId: number): void;
  onOpenTrade(marketId: number): void;
  onOpenMigration(): void;
  onRetryMarkets?(): void;
}

export function buildPortfolioStrip(ctx: MarketsViewContext): HTMLElement {
  const strip = el('section', 'glass-card portfolio-strip');
  const markets = ctx.sortedMarkets();
  const account = ctx.state.account;
  const connected = ctx.walletConnected ? ctx.walletConnected() : account !== null;
  let depositUsd = 0;
  let debtUsd = 0;
  let minHf: number | null = null;
  let pricesAvailable = true;
  if (connected) {
    for (const market of markets) {
      const pos = ctx.resolveActivePositionRecord(market.marketId);
      const isActive = pos !== null && pos.isSunset !== true;
      if (!pos || !isActive) continue;
      const colDecimals = resolveMarketColDecimals(market);
      const loanDecimals = resolveMarketLoanDecimals(market);
      const colUnits = parseIndexedUnits(pos.colAmount, colDecimals);
      const supUnits = parseIndexedUnits(pos.supAmount, loanDecimals);
      const debtUnits = parseIndexedUnits(pos.debtAmount, loanDecimals);
      const colTokens = unitsToNumber(colUnits, colDecimals);
      const supTokens = unitsToNumber(supUnits, loanDecimals);
      const debtTokens = unitsToNumber(debtUnits, loanDecimals);
      const colPriceUsd = resolveLiveTokenPriceUsd(ctx.state.livePrices, market.colSymbol);
      const loanPriceUsd = resolveLiveTokenPriceUsd(ctx.state.livePrices, market.loanSymbol);
      if (colTokens > 0 || supTokens > 0 || debtTokens > 0) {
        if (colPriceUsd === null || loanPriceUsd === null) {
          pricesAvailable = false;
        } else {
          depositUsd += colTokens * colPriceUsd + supTokens * loanPriceUsd;
          debtUsd += debtTokens * loanPriceUsd;
        }
      }
      if (debtTokens > 0) {
        const liveHf = ctx.liveHfValue(market);
        if (liveHf !== null && Number.isFinite(liveHf)) {
          minHf = minHf === null ? liveHf : Math.min(minHf, liveHf);
        }
      }
    }
  }
  const current = ctx.currentMarket() ?? markets[0] ?? null;
  const activePool = current ? displayPairLabel(current.colSymbol, current.loanSymbol) : '—';
  const addItem = (
    label: string,
    value: string,
    valueNode?: HTMLElement,
    hintText?: string
  ): void => {
    const item = el('div', 'portfolio-item');
    item.append(el('div', 'portfolio-label', label));
    const valueWrap = el('div', 'portfolio-value');
    if (valueNode) valueWrap.append(valueNode);
    else valueWrap.textContent = value;
    item.append(valueWrap);
    if (hintText) item.append(el('div', 'hint', hintText));
    strip.append(item);
  };
  addItem(
    ctx.t('portfolio_deposit'),
    connected && pricesAvailable ? formatUsd(depositUsd) : '—'
  );
  addItem(
    ctx.t('portfolio_debt'),
    connected && pricesAvailable ? formatUsd(debtUsd) : '—'
  );
  if (connected && minHf !== null) {
    const hfKind = minHf < 1 ? 'danger' : minHf < 1.5 ? 'warn' : 'ok';
    const hfLabel =
      minHf < 1
        ? ctx.tr('Риск ликвидации', 'Liquidation risk')
        : minHf < 1.5
          ? ctx.tr('Осторожно', 'Caution')
          : ctx.tr('Безопасно', 'Safe');
    const hfNode = el('span', 'row wrap');
    hfNode.append(el('span', 'mono', formatHfNumber(minHf)), badge(hfLabel, hfKind));
    addItem(
      ctx.tr('Мин. HF по портфелю', 'Min portfolio HF'),
      '',
      hfNode
    );
  } else {
    addItem(ctx.tr('Мин. HF по портфелю', 'Min portfolio HF'), '—');
  }
  addItem(
    ctx.t('portfolio_pool'),
    activePool,
    undefined,
    connected
      ? undefined
      : ctx.tr(
          'Подключите кошелёк, чтобы увидеть позицию',
          'Connect a wallet to see your position'
        )
  );
  return strip;
}

function refreshSortHeaders(ctx: MarketsViewContext): void {
  const headers = document.querySelectorAll<HTMLTableCellElement>('.markets-table th[data-sort]');
  headers.forEach((th) => {
    const key = th.dataset.sort as MarketSortKey;
    const label = th.dataset.label ?? '';
    const active = ctx.state.marketSortKey === key;
    const arrow = active ? (ctx.state.marketSortDir === 1 ? '↑' : '↓') : '↕';
    th.textContent = `${label} ${arrow}`;
    th.setAttribute('aria-sort', active ? (ctx.state.marketSortDir === 1 ? 'ascending' : 'descending') : 'none');
  });
}

function applyMarketSort(ctx: MarketsViewContext, key: MarketSortKey): void {
  if (ctx.state.marketSortKey === key) {
    ctx.state.marketSortDir = ctx.state.marketSortDir === 1 ? -1 : 1;
  } else {
    ctx.state.marketSortKey = key;
    ctx.state.marketSortDir = key === 'symbol' ? 1 : -1;
  }
  renderMarketsTableRows(ctx);
  refreshSortHeaders(ctx);
}

function sortableTh(ctx: MarketsViewContext, label: string, key: MarketSortKey): HTMLTableCellElement {
  const active = ctx.state.marketSortKey === key;
  const arrow = active ? (ctx.state.marketSortDir === 1 ? '↑' : '↓') : '↕';
  const th = el('th', undefined, `${label} ${arrow}`);
  th.id = `market-sort-${key}`;
  th.dataset.sort = key;
  th.dataset.label = label;
  th.tabIndex = 0;
  th.setAttribute('tabindex', '0');
  th.setAttribute('role', 'columnheader');
  th.setAttribute('aria-sort', active ? (ctx.state.marketSortDir === 1 ? 'ascending' : 'descending') : 'none');
  th.addEventListener('click', () => applyMarketSort(ctx, key));
  th.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      applyMarketSort(ctx, key);
    }
  });
  return th;
}

export function buildMarketRow(
  ctx: MarketsViewContext,
  market: MarketTelemetry
): HTMLTableRowElement {
  const metrics = ctx.currentMetrics(market);
  const liveReady = ctx.state.livePrices !== null || ctx.state.mode === 'demo';
  const loanDecimals = resolveMarketLoanDecimals(market);
  const rowEl = el(
    'tr',
    `market-row${market.marketId === ctx.state.selectedMarketId ? ' active' : ''}`
  );
  rowEl.dataset.marketId = String(market.marketId);
  rowEl.tabIndex = 0;
  const openRow = (): void => ctx.onOpenTrade(market.marketId);
  rowEl.addEventListener('click', openRow);
  rowEl.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      openRow();
    }
  });

  const pairName = displayPairLabel(market.colSymbol, market.loanSymbol);
  const tooltip = ctx.tr(
    `${pairName} · Доходность ${metrics.supplyAprPct.toFixed(2)}% · Займ ${metrics.borrowAprPct.toFixed(2)}%`,
    `${pairName} · Supply ${metrics.supplyAprPct.toFixed(2)}% · Borrow ${metrics.borrowAprPct.toFixed(2)}%`
  );
  rowEl.title = tooltip;

  const assetTd = el('td');
  assetTd.setAttribute('data-label', ctx.t('th_asset'));
  const tokenCell = el('div', 'token-pair');
  tokenCell.title = tooltip;
  const tokenText = el('div');
  const titleRow = el('div', 'row wrap');
  const symbol = el('div', 'token-name', displayPairLabel(market.colSymbol, market.loanSymbol));
  symbol.title = tooltip;
  titleRow.append(symbol);
  if (metrics.paused || metrics.sunset) {
    titleRow.append(badge(metrics.paused ? ctx.t('market_paused') : ctx.t('market_sunset'), 'warn'));
  }
  tokenText.append(
    titleRow,
    el('div', 'token-symbol', marketHumanSubtitle(market))
  );
  tokenCell.append(buildTokenPairIcon(market.colSymbol, market.loanSymbol), tokenText);
  assetTd.append(tokenCell);

  const suppliedTd = el('td');
  suppliedTd.setAttribute('data-label', ctx.t('th_supplied'));
  suppliedTd.append(
    el(
      'div',
      'token-name',
      `${formatUnitsCompact(metrics.tvlLoanUnits, loanDecimals)} ${displayTokenSymbol(market.loanSymbol)}`
    ),
    el('div', 'token-symbol', liveReady ? formatUsd(metrics.tvlUsd) : '—')
  );

  const sparkTd = el('td', 'col-spark');
  sparkTd.setAttribute('data-label', ctx.tr('Цена 7Д', '7D Price'));
  const sparkCanvas = el('canvas', 'sparkline-canvas');
  sparkCanvas.width = 76;
  sparkCanvas.height = 24;
  sparkCanvas.setAttribute('data-spark-market', String(market.marketId));
  sparkCanvas.setAttribute('aria-hidden', 'true');
  sparkTd.append(sparkCanvas);

  const supplyTd = el('td');
  supplyTd.setAttribute('data-label', ctx.t('th_supply_apy'));
  supplyTd.append(el('span', 'mono', `${metrics.supplyAprPct.toFixed(2)}%`));

  const borrowTd = el('td');
  borrowTd.setAttribute('data-label', ctx.t('th_borrow_apy'));
  borrowTd.append(el('span', 'mono', `${metrics.borrowAprPct.toFixed(2)}%`));

  const ltvTd = el('td');
  ltvTd.setAttribute('data-label', ctx.t('th_max_ltv'));
  ltvTd.append(el('span', 'mono', `${market.lltvPct}%`));

  const utilTd = el('td');
  utilTd.setAttribute('data-label', ctx.t('th_util'));
  const utilCell = el('div', 'util-cell');
  utilCell.append(
    progressBar(metrics.utilizationPct, 100, 'white-fill'),
    el('span', 'mono', `${metrics.utilizationPct.toFixed(1)}%`)
  );
  utilTd.append(utilCell);

  const actionTd = el('td');
  actionTd.setAttribute('data-label', ctx.t('th_action'));
  const openBtn = button(ctx.tr('Открыть', 'Open'), 'btn-glass sm');
  openBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    ctx.onOpenTrade(market.marketId);
  });
  actionTd.append(openBtn);

  rowEl.append(assetTd, suppliedTd, sparkTd, supplyTd, borrowTd, ltvTd, utilTd, actionTd);
  return rowEl;
}

function normalizeMarketFilterSymbol(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const upper = raw.trim().toUpperCase();
  if (!upper) return '';
  if (upper === 'GRAM' || upper === 'WTON') return 'TON';
  if (upper === 'TSTON') return 'LST';
  return upper;
}

function matchesMarketFilter(market: MarketTelemetry, filter: string): boolean {
  if (filter === 'ALL') return true;
  const target = normalizeMarketFilterSymbol(filter);
  if (!target) return true;
  const col = normalizeMarketFilterSymbol(market.colSymbol);
  const loan = normalizeMarketFilterSymbol(market.loanSymbol);
  if (target === 'LST') {
    return (
      market.colSymbol.toLowerCase().includes('tston') ||
      market.loanSymbol.toLowerCase().includes('tston') ||
      market.name.toLowerCase().includes('tston')
    );
  }
  return col === target || loan === target;
}

function deriveMarketFilters(ctx: MarketsViewContext): Array<{ value: string; label: string }> {
  const discovered: string[] = [];
  const seen = new Set<string>();
  const note = (symbol: unknown): void => {
    const value = normalizeMarketFilterSymbol(symbol);
    if (!value || seen.has(value)) return;
    seen.add(value);
    discovered.push(value);
  };
  for (const market of ctx.sortedMarkets()) {
    note(market.colSymbol);
    note(market.loanSymbol);
  }
  // Preserve the existing filter order/labels for GRAM/USDT/tsTON, then append
  // any future market symbols (e.g. STON) dynamically as they are loaded.
  const ordered: string[] = [];
  for (const known of ['USDT', 'TON', 'LST']) {
    if (seen.has(known)) ordered.push(known);
  }
  for (const value of discovered) {
    if (!ordered.includes(value)) ordered.push(value);
  }
  const labelFor = (value: string): string => {
    if (value === 'USDT') return ctx.t('filter_usdt');
    if (value === 'TON') return ctx.t('filter_ton');
    if (value === 'LST') return ctx.t('filter_lst');
    return displayTokenSymbol(value);
  };
  return [
    { value: 'ALL', label: ctx.t('filter_all') },
    ...ordered.map((value) => ({ value, label: labelFor(value) })),
  ];
}

function filteredSortedMarkets(ctx: MarketsViewContext): MarketTelemetry[] {
  const query = ctx.state.marketSearch.trim().toLowerCase();
  const list = ctx
    .sortedMarkets()
    .filter((m) => matchesMarketFilter(m, ctx.state.marketFilter))
    .filter((m) => {
      if (!query) return true;
      const hay = `${m.name} ${m.colSymbol} ${m.loanSymbol} ${m.colSymbol}/${m.loanSymbol} ${displayPairLabel(m.colSymbol, m.loanSymbol)} #${m.marketId}`;
      return hay.toLowerCase().includes(query);
    });
  const dir = ctx.state.marketSortDir;
  const key = ctx.state.marketSortKey;
  list.sort((a, b) => {
    if (key === 'symbol') {
      return `${a.colSymbol}/${a.loanSymbol}`.localeCompare(`${b.colSymbol}/${b.loanSymbol}`) * dir;
    }
    const ma = ctx.currentMetrics(a);
    const mb = ctx.currentMetrics(b);
    const val = (m: MarketTelemetry, mm: MarketMetrics): number => {
      if (key === 'tvl') return mm.tvlUsd;
      if (key === 'supplyApy') return mm.supplyAprPct;
      if (key === 'borrowApy') return mm.borrowAprPct;
      if (key === 'maxLtv') return m.lltvPct;
      return mm.utilizationPct;
    };
    return (val(a, ma) - val(b, mb)) * dir;
  });
  return list;
}

function appendMarketRows(ctx: MarketsViewContext, tbody: HTMLElement): void {
  const rows = filteredSortedMarkets(ctx);
  tbody.replaceChildren();
  if (rows.length === 0) {
    const tr = el('tr');
    const td = el('td', 'empty-cell');
    td.colSpan = 8;
    if (
      isIndexerUnavailable({
        dataError: ctx.state.dataError,
        healthState: ctx.state.healthState,
      })
    ) {
      const offline = el('div', 'empty-offline');
      offline.append(
        el(
          'span',
          'empty-offline-text',
          ctx.tr('API индексера недоступен', 'Indexer API unavailable')
        )
      );
      const retryBtn = button(ctx.tr('Повторить', 'Retry'), 'btn-glass sm', 'markets-retry-btn');
      retryBtn.addEventListener('click', () => ctx.onRetryMarkets?.());
      offline.append(retryBtn);
      td.append(offline);
    } else {
      td.textContent = ctx.t('markets_empty');
    }
    tr.append(td);
    tbody.append(tr);
    return;
  }
  for (const market of rows) tbody.append(buildMarketRow(ctx, market));
}

export function renderMarketsTableRows(ctx: MarketsViewContext): void {
  const tbody = document.getElementById('marketsTableBody');
  if (tbody) appendMarketRows(ctx, tbody);
  drawMarketSparklines(ctx);
}

function applyMarketFilter(ctx: MarketsViewContext, filter: string): void {
  ctx.state.marketFilter = filter;
  const buttons = document.querySelectorAll('.markets-card .mkt-filter-btn');
  buttons.forEach((node) => {
    if (node instanceof HTMLElement) {
      node.classList.toggle('active', node.dataset.filter === filter);
    }
  });
  renderMarketsTableRows(ctx);
}

function buildMarketsTableCard(ctx: MarketsViewContext): HTMLElement {
  const section = el('section', 'glass-card panel-card markets-card');
  const toolbar = el('div', 'markets-toolbar');
  const filterGroup = el('div', 'mkt-filter-group');
  for (const filter of deriveMarketFilters(ctx)) {
    const filterBtn = button(
      filter.label,
      `mkt-filter-btn${ctx.state.marketFilter === filter.value ? ' active' : ''}`
    );
    filterBtn.dataset.filter = filter.value;
    filterBtn.addEventListener('click', () => applyMarketFilter(ctx, filter.value));
    filterGroup.append(filterBtn);
  }
  const searchInput = el('input', 'search-input');
  searchInput.id = 'marketSearchInput';
  searchInput.type = 'text';
  searchInput.placeholder = ctx.t('markets_search');
  searchInput.value = ctx.state.marketSearch;
  searchInput.autocomplete = 'off';
  searchInput.addEventListener('input', () => {
    ctx.state.marketSearch = searchInput.value;
    renderMarketsTableRows(ctx);
  });
  toolbar.append(filterGroup, searchInput);
  section.append(toolbar);

  const tableWrap = el('div', 'table-wrap');
  const table = el('table', 'markets-table');
  const thead = el('thead');
  const headRow = el('tr');
  headRow.append(
    sortableTh(ctx, ctx.t('th_asset'), 'symbol'),
    sortableTh(ctx, ctx.t('th_supplied'), 'tvl'),
    el('th', 'no-sort col-spark', ctx.tr('Цена 7Д', '7D Price')),
    sortableTh(ctx, ctx.t('th_supply_apy'), 'supplyApy'),
    sortableTh(ctx, ctx.t('th_borrow_apy'), 'borrowApy'),
    sortableTh(ctx, ctx.t('th_max_ltv'), 'maxLtv'),
    sortableTh(ctx, ctx.t('th_util'), 'util')
  );
  headRow.append(el('th', 'no-sort action-head', ctx.t('th_action')));
  thead.append(headRow);
  const tbody = el('tbody');
  tbody.id = 'marketsTableBody';
  appendMarketRows(ctx, tbody);
  table.append(thead, tbody);
  tableWrap.append(table);
  section.append(tableWrap);
  return section;
}

function buildUpgradeBanner(ctx: MarketsViewContext): HTMLElement | null {
  const demoUpgradeActive = ctx.state.mode === 'demo' && ctx.state.demoSimulateUpgrade;
  if (!hasUpgradeAvailable(ctx.state.registry, demoUpgradeActive)) return null;
  const banner = el('div', 'banner upgrade migration-banner');
  banner.id = 'markets-upgrade-banner';
  const copy = el('div', 'banner-copy');
  copy.append(
    el('div', 'banner-title', ctx.t('migration_banner_prefix')),
    el('div', 'small muted', ctx.t('migration_title'))
  );
  const openBtn = button(ctx.t('migration_banner_open'), 'btn-glass sm', 'btn-open-migration-settings');
  openBtn.append(buildArrowSvg('right'));
  openBtn.addEventListener('click', () => ctx.onOpenMigration());
  banner.append(copy, openBtn);
  return banner;
}

export function buildMarketsPage(ctx: MarketsViewContext): HTMLElement[] {
  const content: HTMLElement[] = [];
  const previewNotice = buildRegistryPreviewNotice({
    registryConfigured: ctx.state.registryConfigured,
    registry: ctx.state.registry,
    mode: ctx.state.mode,
  });
  if (previewNotice) content.push(previewNotice);
  const banner = buildUpgradeBanner(ctx);
  if (banner) content.push(banner);
  content.push(buildPortfolioStrip(ctx), buildMarketsTableCard(ctx));
  return content;
}

function drawSparklinePlaceholder(
  context: CanvasRenderingContext2D,
  width: number,
  height: number
): void {
  try {
    context.clearRect(0, 0, width, height);
  } catch {
    // Minimal or restricted canvas context.
  }
  if (typeof context.fillText !== 'function') return;
  try {
    context.fillStyle = 'rgba(245, 245, 246, 0.38)';
    context.font = '500 12px "JetBrains Mono", ui-monospace, monospace';
    context.textAlign = 'center';
    context.textBaseline = 'middle';
    context.fillText('—', width / 2, height / 2 + 1);
  } catch {
    // Mock or restricted canvas context.
  }
}

export function drawMarketSparklines(ctx: MarketsViewContext): void {
  const canvases = document.querySelectorAll<HTMLCanvasElement>(
    'canvas.sparkline-canvas[data-spark-market]'
  );
  const demoMode = ctx.state.mode === 'demo';
  const dpr = Math.max(
    1,
    Math.min(
      3,
      (typeof window !== 'undefined' && typeof window.devicePixelRatio === 'number'
        ? window.devicePixelRatio
        : 1) || 1
    )
  );
  canvases.forEach((canvas) => {
    const marketId = Number(canvas.dataset.sparkMarket);
    const market = ctx.sortedMarkets().find((m) => m.marketId === marketId);
    if (!market) return;
    // Demo mode is synthetic: never fetch or render real network history.
    if (!demoMode) ctx.ensureSparklineHistory?.(market.marketId);
    let context: CanvasRenderingContext2D | null = null;
    try {
      context = canvas.getContext('2d');
    } catch {
      context = null;
    }
    if (!context) return;
    const rect =
      typeof canvas.getBoundingClientRect === 'function'
        ? canvas.getBoundingClientRect()
        : { width: 76, height: 24 };
    const cssW = Math.max(76, Math.round(rect.width || 76));
    const cssH = Math.max(24, Math.round(rect.height || 24));
    const targetW = Math.max(1, Math.round(cssW * dpr));
    const targetH = Math.max(1, Math.round(cssH * dpr));
    if (canvas.width !== targetW) canvas.width = targetW;
    if (canvas.height !== targetH) canvas.height = targetH;
    if (typeof context.setTransform === 'function') {
      context.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    const history = demoMode
      ? undefined
      : ctx.state.livePriceHistory[`${market.marketId}:7d`];
    const values: number[] = [];
    if (history) {
      for (const point of history.points) {
        if (
          point &&
          typeof point.price === 'number' &&
          Number.isFinite(point.price) &&
          point.price > 0
        ) {
          values.push(point.price);
        }
      }
    }
    if (values.length < 2) {
      canvas.dataset.sparkState = 'empty';
      drawSparklinePlaceholder(context, cssW, cssH);
      return;
    }
    canvas.dataset.sparkState = 'ready';
    const positive = values[values.length - 1] >= values[0];
    drawMiniSparkline(context, cssW, cssH, values, positive);
  });
}
