/**
 * Localization dictionary for the standalone Aegis Exchange App.
 *
 * English is the default and shipping UI language. Legacy Russian values are
 * retained only for helper-level compatibility behind explicit `'ru'` args;
 * every key exists in both dictionaries so English mode can never leak
 * Russian copy.
 */

export type UiLang = 'ru' | 'en';

const RU = {
  // Topbar
  nav_markets: 'Рынки',
  nav_trade: 'Операции',
  nav_swap: 'Обмен',
  nav_connect_wallet: 'Подключить кошелёк',

  // Markets view
  markets_title: 'Рынки',
  markets_search: 'Поиск по паре или активу',
  markets_filter_all: 'Все',
  markets_filter_stable: 'Стейблкоины',
  markets_filter_ton: 'GRAM',
  th_pair: 'Пара',
  th_supplied: 'Внесено',
  th_supply_apy: 'Доходность (APR)',
  th_borrow_apy: 'Ставка займа (APR)',
  th_max_ltv: 'Макс. LTV',
  th_util: 'Загрузка',
  th_trend_7d: 'Цена 7д',
  btn_open_market: 'Открыть',
  pf_supplied: 'Внесено',
  pf_debt: 'Долг',
  pf_health: 'Health Factor',
  pf_active_pool: 'Активный пул',

  // Exchange / trade view
  ticker_price: 'Цена',
  ticker_24h: 'За 24ч',
  ticker_supply_apy: 'Доходность вклада (APR)',
  ticker_borrow_apy: 'Ставка займа (APR)',
  ticker_tvl: 'TVL пула',
  ticker_available: 'Доступно',
  ticker_util: 'Загрузка пула',
  chart_tab_tvl: 'Депозиты (TVL)',
  chart_tab_apy: 'Доходность (APR)',
  chart_tab_price: 'Цена',
  chart_tab_irm: 'Кривая ставок',
  tf_24h: '24ч',
  tf_7d: '7д',
  tf_30d: '30д',
  tf_90d: '90д',
  source_live_prices: 'Живые цены оракула',
  source_pool_snapshot: 'Снимок состояния пула',
  irm_explain:
    'До {kink}% ставки стабильны. Выше {kink}% ставка резко растёт, чтобы в пуле всегда оставались деньги на вывод.',
  tab_position: 'Моя позиция',
  tab_liquidity: 'Ликвидность пула',
  tab_history: 'История TX',
  action_supply: 'Внести',
  action_borrow: 'Занять',
  action_more: 'Ещё',
  est_annual_yield: '≈ {usd} / год',
  btn_tech_boc: 'Технические детали (BOC)',
  receipt_op: 'Операция',
  receipt_amount: 'Сумма',
  receipt_gas: 'Комиссия сети',
  receipt_status: 'Статус',
  receipt_gas_note: 'Комиссия сети списывается в TON с подключённого кошелька.',
  hf_safe: 'Безопасно',
  hf_caution: 'Внимание',
  hf_risk: 'Риск ликвидации',
  hf_none: 'Нет долга',

  // Action labels (transaction types)
  action_deposit_col: 'Внести обеспечение',
  action_repay: 'Погасить',
  action_withdraw_sup: 'Вывести вклад',
  action_withdraw_col: 'Вывести обеспечение',
  action_emergency_exit: 'Экстренный выход',
  action_claim_refund: 'Забрать возврат',
  action_wton_wrap: 'Обернуть GRAM → wTON',

  // TON Connect wallet modal
  wallet_modal_title: 'Подключить кошелёк',
  wallet_scan_qr: 'Отсканируйте QR-код в кошельке',
  wallet_open_app: 'Открыть в приложении',
  wallet_tag_ext: 'Расширение',
  wallet_tag_qr: 'QR',
  wallet_test_title: 'Тестовый адрес (локально)',
  wallet_use_test: 'Использовать тест-адрес',
  wallet_disconnect: 'Отключить',
  wallet_switch: 'Сменить кошелёк',
  wallet_copy: 'Копировать адрес',
  wallet_copied: 'Скопировано',

  // Settings drawer
  settings_title: 'Настройки',
  settings_tab_network: 'Сеть и API',
  settings_tab_pq: 'Ключ PQ',
  settings_tab_oracle: 'Оракул и KYT',
  settings_tab_migration: 'Миграция V1→V2',
  api_connected: 'Подключено',
  api_offline: 'API недоступен',
  api_endpoint_label: 'API-эндпоинт',

  // Errors and validation
  err_positive_amount: 'Сумма должна быть больше нуля',
  err_connect_wallet: 'Подключите кошелёк, чтобы продолжить',
  err_invalid_address: 'Некорректный адрес TON',
  err_kyt_blocked: 'Операция отклонена KYT-проверкой',
  err_busy: 'Операция уже выполняется, подождите',
};

type I18nKey = keyof typeof RU;

const EN: Record<I18nKey, string> = {
  // Topbar
  nav_markets: 'Markets',
  nav_trade: 'Trade',
  nav_swap: 'Swap',
  nav_connect_wallet: 'Connect wallet',

  // Markets view
  markets_title: 'Markets',
  markets_search: 'Search by pair or asset',
  markets_filter_all: 'All',
  markets_filter_stable: 'Stablecoins',
  markets_filter_ton: 'GRAM',
  th_pair: 'Pair',
  th_supplied: 'Supplied',
  th_supply_apy: 'Supply APR',
  th_borrow_apy: 'Borrow APR',
  th_max_ltv: 'Max LTV',
  th_util: 'Utilization',
  th_trend_7d: '7d price',
  btn_open_market: 'Open',
  pf_supplied: 'Supplied',
  pf_debt: 'Debt',
  pf_health: 'Health factor',
  pf_active_pool: 'Active pool',

  // Exchange / trade view
  ticker_price: 'Price',
  ticker_24h: '24h',
  ticker_supply_apy: 'Supply APR',
  ticker_borrow_apy: 'Borrow APR',
  ticker_tvl: 'Pool TVL',
  ticker_available: 'Available',
  ticker_util: 'Pool utilization',
  chart_tab_tvl: 'Deposits (TVL)',
  chart_tab_apy: 'APR',
  chart_tab_price: 'Price',
  chart_tab_irm: 'Rate curve',
  tf_24h: '24h',
  tf_7d: '7d',
  tf_30d: '30d',
  tf_90d: '90d',
  source_live_prices: 'Live oracle prices',
  source_pool_snapshot: 'Pool state snapshot',
  irm_explain:
    'Up to {kink}% rates stay stable. Above {kink}% the rate rises sharply so the pool always keeps funds available for withdrawals.',
  tab_position: 'My position',
  tab_liquidity: 'Pool liquidity',
  tab_history: 'TX history',
  action_supply: 'Supply',
  action_borrow: 'Borrow',
  action_more: 'More',
  est_annual_yield: '≈ {usd} / yr',
  btn_tech_boc: 'Technical details (BOC)',
  receipt_op: 'Operation',
  receipt_amount: 'Amount',
  receipt_gas: 'Network fee',
  receipt_status: 'Status',
  receipt_gas_note: 'Network fee is paid in TON from your connected wallet.',
  hf_safe: 'Safe',
  hf_caution: 'Caution',
  hf_risk: 'Liquidation risk',
  hf_none: 'No debt',

  // Action labels (transaction types)
  action_deposit_col: 'Deposit collateral',
  action_repay: 'Repay',
  action_withdraw_sup: 'Withdraw supply',
  action_withdraw_col: 'Withdraw collateral',
  action_emergency_exit: 'Emergency exit',
  action_claim_refund: 'Claim refund',
  action_wton_wrap: 'Wrap GRAM → wTON',

  // TON Connect wallet modal
  wallet_modal_title: 'Connect wallet',
  wallet_scan_qr: 'Scan the QR code with your wallet',
  wallet_open_app: 'Open in app',
  wallet_tag_ext: 'Extension',
  wallet_tag_qr: 'QR',
  wallet_test_title: 'Test address (local)',
  wallet_use_test: 'Use test address',
  wallet_disconnect: 'Disconnect',
  wallet_switch: 'Switch wallet',
  wallet_copy: 'Copy address',
  wallet_copied: 'Copied',

  // Settings drawer
  settings_title: 'Settings',
  settings_tab_network: 'Network & API',
  settings_tab_pq: 'PQ Key',
  settings_tab_oracle: 'Oracle & KYT',
  settings_tab_migration: 'Migration V1→V2',
  api_connected: 'Connected',
  api_offline: 'API unavailable',
  api_endpoint_label: 'API endpoint',

  // Errors and validation
  err_positive_amount: 'Amount must be greater than zero',
  err_connect_wallet: 'Connect a wallet to continue',
  err_invalid_address: 'Invalid TON address',
  err_kyt_blocked: 'Operation declined by KYT screening',
  err_busy: 'An operation is already in progress, please wait',
};

export const I18N: Record<UiLang, Record<string, string>> = {
  ru: RU,
  en: EN,
};

/**
 * Translate a key with optional `{placeholder}` interpolation.
 * Falls back to English when a key is missing in the selected language;
 * English mode never falls back to Russian.
 */
export function translate(
  lang: UiLang,
  key: string,
  vars?: Record<string, string | number>
): string {
  const dict = lang === 'ru' ? I18N.ru : I18N.en;
  const template = dict?.[key] ?? I18N.en[key] ?? key;
  if (!vars) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name: string) => {
    if (!Object.prototype.hasOwnProperty.call(vars, name)) return match;
    const value = vars[name];
    if (value === undefined || value === null) return match;
    return String(value);
  });
}

const ACTION_KEYS = new Map<string, I18nKey>([
  ['supply', 'action_supply'],
  ['deposit_col', 'action_deposit_col'],
  ['borrow', 'action_borrow'],
  ['repay', 'action_repay'],
  ['withdraw_sup', 'action_withdraw_sup'],
  ['withdraw_col', 'action_withdraw_col'],
  ['emergency_exit', 'action_emergency_exit'],
  ['claim_refund', 'action_claim_refund'],
  ['wton_wrap', 'action_wton_wrap'],
]);

/** Localized label for a transaction action id; unknown labels pass through verbatim. */
export function localizeActionLabel(lang: UiLang, action: string): string {
  const key = ACTION_KEYS.get(action);
  return key ? translate(lang, key) : action;
}
