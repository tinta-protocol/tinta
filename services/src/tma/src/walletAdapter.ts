/**
 * Lightweight TON wallet adapter for the standalone Test Web App.
 *
 * - Watch/test mode: paste any TON Basechain (wc=0) raw or friendly address.
 * - Optional TON Connect 2.0 bridge: auto-detects an injected `window.ton` /
 *   `window.tonConnectUI`-style provider and exposes a minimal connect /
 *   sendTransaction surface. Nothing is loaded from a remote CDN.
 * - Official `@tonconnect/sdk` integration: static wallet options (Tonkeeper,
 *   MyTonWallet, Wallet in Telegram, Tonhub), universal link / QR helper,
 *   injected extension bridge support, session restore, and transaction send.
 */

import './bufferShim';
import { Address } from '@ton/core';
import { TonConnect } from '@tonconnect/sdk';
import type {
  IStorage,
  SendTransactionRequest,
  Wallet as TonConnectWallet,
} from '@tonconnect/sdk';
import type {
  ActionConfiguration,
  ConnectedWallet as TonConnectUiConnectedWallet,
  PartialColorsSet,
  TonConnectUI,
  TonConnectUiCreateOptions,
  TonConnectUiOptions,
  UIPreferences,
} from '@tonconnect/ui';

type TonConnectUiModule = typeof import('@tonconnect/ui');
let tonConnectUiModulePromise: Promise<TonConnectUiModule> | null = null;

const TONCONNECT_STORAGE_BRIDGE_CONNECTION_KEY = 'ton-connect-storage_bridge-connection';
const TONCONNECT_ACTIONS_CONFIG = {
  modals: 'all',
  notifications: 'all',
} as const satisfies ActionConfiguration;

function hasStoredTonConnectBridgeConnection(): boolean {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return false;
    const stored = window.localStorage.getItem(TONCONNECT_STORAGE_BRIDGE_CONNECTION_KEY);
    return typeof stored === 'string' && stored.trim().length > 0;
  } catch {
    return false;
  }
}

declare const __VITE_TONCONNECT_MANIFEST_URL__: string | undefined;

function loadTonConnectUiModule(): Promise<TonConnectUiModule> {
  if (!tonConnectUiModulePromise) {
    tonConnectUiModulePromise = import('@tonconnect/ui');
  }
  return tonConnectUiModulePromise;
}

export type WalletAdapterMode = 'watch' | 'tonconnect';

export interface CanonicalTonAddress {
  /** Canonical raw form: `0:<64 lowercase hex>`. */
  raw: string;
  /** Non-bounceable URL-safe user-friendly form (`UQ...`). */
  friendly: string;
  /** Bounceable URL-safe user-friendly form (`EQ...`). */
  friendlyBounceable: string;
  workchain: 0;
  hashHex: string;
}

export class WalletAdapterError extends Error {
  constructor(
    message: string,
    readonly code:
      | 'invalid_address'
      | 'unsupported_workchain'
      | 'unavailable'
      | 'unsupported'
      | 'connect_failed'
      | 'not_connected' = 'invalid_address'
  ) {
    super(message);
    this.name = 'WalletAdapterError';
  }
}

export const DEFAULT_TEST_WALLET_ADDRESS =
  '0:a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef';

// ---------------------------------------------------------------------------
// Official @tonconnect/ui modal theming / language
// ---------------------------------------------------------------------------

export type TonConnectUiLanguage = 'ru' | 'en';

export interface TonConnectUiThemeOptions {
  theme: 'DARK' | 'LIGHT' | 'SYSTEM';
  borderRadius: 'm' | 's' | 'none';
  colorsSet: {
    DARK?: PartialColorsSet;
    LIGHT?: PartialColorsSet;
  };
}

export const TONCONNECT_UI_THEME_OPTIONS: TonConnectUiThemeOptions = {
  theme: 'DARK',
  borderRadius: 'm',
  colorsSet: {
    DARK: {
      accent: '#f5f5f6',
      connectButton: {
        background: '#f5f5f6',
        foreground: '#050507',
      },
      background: {
        primary: '#0d0f14',
        secondary: '#14171f',
        segment: '#1b1f29',
        qr: '#ffffff',
      },
      text: {
        primary: '#f5f5f6',
        secondary: '#9ea4b0',
      },
    },
  },
};

function formatAddress(addr: Address): CanonicalTonAddress {
  const hashHex = addr.hash.toString('hex');
  return {
    raw: `0:${hashHex}`,
    friendly: addr.toString({ bounceable: false, urlSafe: true, testOnly: false }),
    friendlyBounceable: addr.toString({ bounceable: true, urlSafe: true, testOnly: false }),
    workchain: 0,
    hashHex,
  };
}

/** Validates and canonicalizes a Basechain (wc=0) raw or friendly TON address. */
export function canonicalizeTonAddress(input: string): CanonicalTonAddress {
  if (typeof input !== 'string') {
    throw new WalletAdapterError('TON address must be a string', 'invalid_address');
  }
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new WalletAdapterError('TON address is empty', 'invalid_address');
  }
  if (trimmed.length > 128) {
    throw new WalletAdapterError('TON address is too long', 'invalid_address');
  }
  let parsed: Address;
  try {
    parsed = Address.parse(trimmed);
  } catch {
    throw new WalletAdapterError(
      'Invalid TON address (expected raw 0:<64 hex> or 48-char friendly base64url)',
      'invalid_address'
    );
  }
  if (parsed.workChain !== 0) {
    throw new WalletAdapterError(
      parsed.workChain === -1
        ? 'Masterchain (workchain -1) addresses are not supported; Basechain (wc=0) only'
        : `Only Basechain (workchain 0) addresses are supported (got workchain ${parsed.workChain})`,
      'unsupported_workchain'
    );
  }
  return formatAddress(parsed);
}

export type AddressValidationResult =
  | { ok: true; address: CanonicalTonAddress }
  | { ok: false; error: string; code: WalletAdapterError['code'] };

export function validateTonAddress(input: string): AddressValidationResult {
  try {
    return { ok: true, address: canonicalizeTonAddress(input) };
  } catch (err) {
    if (err instanceof WalletAdapterError) {
      return { ok: false, error: err.message, code: err.code };
    }
    return { ok: false, error: 'Invalid TON address', code: 'invalid_address' };
  }
}

/** Resolves an Address or raw/friendly string to a validated Basechain Address. */
export function resolveBasechainAddress(
  input: Address | string,
  field = 'address'
): Address {
  if (input instanceof Address) {
    if (input.workChain !== 0) {
      throw new WalletAdapterError(
        `${field} must be a Basechain (workchain 0) address (got workchain ${input.workChain})`,
        'unsupported_workchain'
      );
    }
    if (!input.hash || input.hash.length !== 32) {
      throw new WalletAdapterError(`${field} has an invalid 32-byte hash`, 'invalid_address');
    }
    return input;
  }
  if (typeof input === 'string') {
    try {
      const canonical = canonicalizeTonAddress(input);
      return Address.parse(canonical.raw);
    } catch (err) {
      if (err instanceof WalletAdapterError) {
        throw new WalletAdapterError(`${field}: ${err.message}`, err.code);
      }
      throw new WalletAdapterError(`${field}: invalid TON address`, 'invalid_address');
    }
  }
  throw new WalletAdapterError(`${field} must be an Address or TON address string`, 'invalid_address');
}

// ---------------------------------------------------------------------------
// TON Connect 2.0 wallet options (official registry bridge / universal links)
// ---------------------------------------------------------------------------

export interface TonConnectWalletOption {
  id: 'tonkeeper' | 'mytonwallet' | 'telegram-wallet' | 'tonhub';
  name: string;
  bridgeUrl: string;
  universalLink: string;
  jsBridgeKey?: string;
  injectedAvailable: boolean;
}

interface TonConnectWalletDefinition {
  id: TonConnectWalletOption['id'];
  name: string;
  bridgeUrl: string;
  universalLink: string;
  jsBridgeKey?: string;
}

const TON_CONNECT_WALLET_DEFINITIONS: readonly TonConnectWalletDefinition[] = [
  {
    id: 'tonkeeper',
    name: 'Tonkeeper',
    bridgeUrl: 'https://bridge.tonapi.io/bridge',
    universalLink: 'https://app.tonkeeper.com/ton-connect',
    jsBridgeKey: 'tonkeeper',
  },
  {
    id: 'mytonwallet',
    name: 'MyTonWallet',
    bridgeUrl: 'https://tonconnectbridge.mytonwallet.org/bridge/',
    universalLink: 'https://connect.mytonwallet.org',
    jsBridgeKey: 'mytonwallet',
  },
  {
    id: 'telegram-wallet',
    name: 'Wallet in Telegram',
    bridgeUrl: 'https://walletbot.me/tonconnect-bridge/bridge',
    universalLink: 'https://t.me/wallet?attach=wallet',
  },
  {
    id: 'tonhub',
    name: 'Tonhub',
    bridgeUrl: 'https://connect.tonhubapi.com/tonconnect',
    universalLink: 'https://tonhub.com/ton-connect',
    jsBridgeKey: 'tonhub',
  },
];

const TON_CONNECT_TIMEOUT_MS = 180_000;
const TON_CONNECT_UI_TIMEOUT_MS = 15_000;

export async function withTimeout<T>(
  promise: PromiseLike<T> | T,
  timeoutMs: number,
  timeoutError: () => Error
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      Promise.resolve(promise),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(timeoutError()), timeoutMs);
        const maybeUnref = timer as unknown as { unref?: () => void };
        if (maybeUnref && typeof maybeUnref.unref === 'function') maybeUnref.unref();
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function createTonConnectStorage(): IStorage {
  const memory = new Map<string, string>();
  const getLocalStorage = (): Storage | null => {
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        const probe = '__aegis_tonconnect_probe__';
        window.localStorage.setItem(probe, '1');
        window.localStorage.removeItem(probe);
        return window.localStorage;
      }
    } catch {
      // Ignore inaccessible window.localStorage.
    }
    return null;
  };
  const local = getLocalStorage();
  return {
    getItem: async (key: string): Promise<string | null> => {
      if (local) {
        try {
          const value = local.getItem(key);
          if (value !== null) return value;
        } catch {
          // Fall through to memory mirror.
        }
      }
      return memory.has(key) ? (memory.get(key) as string) : null;
    },
    setItem: async (key: string, value: string): Promise<void> => {
      memory.set(key, value);
      if (local) {
        try {
          local.setItem(key, value);
        } catch {
          // Keep the in-memory copy if persistent storage is unavailable.
        }
      }
    },
    removeItem: async (key: string): Promise<void> => {
      memory.delete(key);
      if (local) {
        try {
          local.removeItem(key);
        } catch {
          // Ignore storage removal errors.
        }
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Optional TON Connect v2 bridge interface (no external SDK import)
// ---------------------------------------------------------------------------

export interface TonConnectMessage {
  address: string;
  amount: string;
  payload?: string;
  stateInit?: string;
}

export interface TonConnectRequest {
  validUntil: number;
  network?: string;
  from?: string;
  messages: TonConnectMessage[];
}

export interface TonConnectAccountLike {
  address?: string;
  chain?: string;
  publicKey?: string;
}

export interface TonConnectBridgeLike {
  connected?: boolean;
  account?: TonConnectAccountLike | string | null;
  connect?: (options?: Record<string, unknown>) => unknown;
  disconnect?: () => unknown;
  openModal?: () => unknown;
  closeModal?: () => unknown;
  sendTransaction?: (tx: TonConnectRequest) => unknown;
  onStatusChange?: (cb: (wallet: unknown) => void) => (() => void) | void;
  restoreConnection?: () => unknown;
  getWallets?: () => unknown;
  provider?: TonConnectBridgeLike;
  tonConnect?: TonConnectBridgeLike;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** Resolves the manifest URL from compile-time env or relative page origin. */
export function resolveTonConnectManifestUrl(
  manifestUrl = './tonconnect-manifest.json',
  win?: unknown
): string {
  const envManifest = readCompileTimeTonConnectManifestUrl();
  const raw =
    envManifest || (typeof manifestUrl === 'string' ? manifestUrl.trim() : '');

  // Explicitly reject dangerous or non-web schemes before any resolution.
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(raw);
  if (schemeMatch) {
    const scheme = schemeMatch[1]!.toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      throw new WalletAdapterError(
        `Unsupported TON Connect manifest URL scheme "${scheme}:"; only https:// (or loopback http://) is allowed`,
        'invalid_address'
      );
    }
    return validateTonConnectManifestUrl(raw);
  }

  let href: string | null = null;
  const root =
    win !== undefined
      ? isRecord(win)
        ? win
        : null
      : typeof window !== 'undefined' && isRecord(window)
        ? (window as unknown as Record<string, unknown>)
        : null;
  if (root && isRecord(root.location) && typeof root.location.href === 'string') {
    href = root.location.href;
  }
  if (!href) {
    try {
      if (
        typeof window !== 'undefined' &&
        window.location &&
        typeof window.location.href === 'string'
      ) {
        href = window.location.href;
      }
    } catch {
      // Ignore inaccessible window.location.
    }
  }

  if (raw.startsWith('//')) {
    if (!href) {
      throw new WalletAdapterError(
        'TON Connect manifest URL must be absolute https:// when no page origin is available',
        'invalid_address'
      );
    }
  }

  if (href) {
    let resolved: string;
    try {
      resolved = new URL(raw, href).toString();
    } catch {
      throw new WalletAdapterError(
        `Invalid TON Connect manifest URL: ${raw}`,
        'invalid_address'
      );
    }
    return validateTonConnectManifestUrl(resolved);
  }
  return raw;
}

function readCompileTimeTonConnectManifestUrl(): string {
  try {
    if (typeof __VITE_TONCONNECT_MANIFEST_URL__ === 'string') {
      const value = __VITE_TONCONNECT_MANIFEST_URL__.trim();
      if (value) return value;
    }
  } catch {
    // Not defined in this runtime.
  }
  try {
    const value = (globalThis as unknown as Record<string, unknown>)
      .__VITE_TONCONNECT_MANIFEST_URL__;
    if (typeof value === 'string' && value.trim()) return value.trim();
  } catch {
    // Ignore inaccessible global values.
  }
  return '';
}

function validateTonConnectManifestUrl(candidate: string): string {
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new WalletAdapterError(
      `Invalid TON Connect manifest URL: ${candidate}`,
      'invalid_address'
    );
  }
  const protocol = parsed.protocol.toLowerCase();
  if (protocol === 'data:' || protocol === 'blob:' || protocol === 'javascript:') {
    throw new WalletAdapterError(
      `Rejected TON Connect manifest URL scheme "${protocol.slice(0, -1)}:"; only https:// (or loopback http://) is allowed`,
      'invalid_address'
    );
  }
  if (protocol === 'https:') {
    return parsed.toString();
  }
  if (protocol === 'http:') {
    const host = parsed.hostname.toLowerCase();
    const isLoopback =
      host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
    if (isLoopback) return parsed.toString();
    throw new WalletAdapterError(
      'TON Connect manifest URL must use https:// (http:// is allowed only for localhost/127.0.0.1)',
      'invalid_address'
    );
  }
  throw new WalletAdapterError(
    `Unsupported TON Connect manifest URL scheme "${protocol.slice(0, -1)}:"; only https:// (or loopback http://) is allowed`,
    'invalid_address'
  );
}

/** Detects an optionally injected TON Connect / TON wallet provider. */
export function detectInjectedTonConnect(win?: unknown): TonConnectBridgeLike | null {
  const root =
    win !== undefined
      ? win
      : typeof window !== 'undefined'
        ? (window as unknown)
        : undefined;
  if (!isRecord(root)) return null;
  const candidates: unknown[] = [
    root.tonConnectUI,
    root.tonconnect,
    root.ton,
    root.aegisTonConnect,
    root.tonConnect,
  ];
  for (const candidate of candidates) {
    if (!isRecord(candidate)) continue;
    const record = candidate as TonConnectBridgeLike & Record<string, unknown>;
    if (
      typeof record.openModal === 'function' ||
      typeof record.connect === 'function' ||
      typeof record.sendTransaction === 'function' ||
      typeof record.restoreConnection === 'function' ||
      typeof record.getWallets === 'function'
    ) {
      return record;
    }
    if (isRecord(record.tonConnect)) return record.tonConnect as TonConnectBridgeLike;
    if (isRecord(record.provider)) return record.provider as TonConnectBridgeLike;
  }
  return null;
}

function extractAddressCandidate(value: unknown, depth = 0): string | null {
  if (depth > 3) return null;
  if (typeof value === 'string') return value.trim() || null;
  if (!isRecord(value)) return null;
  if (typeof value.address === 'string') return value.address;
  if (isRecord(value.account)) {
    const nested = extractAddressCandidate(value.account, depth + 1);
    if (nested) return nested;
  }
  if (isRecord(value.wallet)) {
    const nested = extractAddressCandidate(value.wallet, depth + 1);
    if (nested) return nested;
  }
  return null;
}

type TonConnectChainId = '-239' | '-3';

/** Normalizes TON Connect chain ids to mainnet `'-239'` / testnet `'-3'`. */
function normalizeTonConnectChain(raw: unknown): TonConnectChainId | null {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    if (raw === -239) return '-239';
    if (raw === -3) return '-3';
    return null;
  }
  if (typeof raw === 'string') {
    const normalized = raw.trim().toLowerCase();
    if (normalized === '-239' || normalized === 'mainnet') return '-239';
    if (normalized === '-3' || normalized === 'testnet') return '-3';
  }
  return null;
}

function extractChainCandidate(value: unknown, depth = 0): TonConnectChainId | null {
  if (depth > 3 || !isRecord(value)) return null;
  const direct = normalizeTonConnectChain(value.chain);
  if (direct) return direct;
  for (const key of ['account', 'wallet', 'provider', 'tonConnect'] as const) {
    const nested = value[key];
    if (isRecord(nested)) {
      const candidate = extractChainCandidate(nested, depth + 1);
      if (candidate) return candidate;
    }
  }
  return null;
}

export function toTonConnectRequest(params: {
  destination: string;
  amountNano: bigint;
  payloadBase64: string;
  validUntil?: number;
  network?: string;
}): TonConnectRequest {
  if (params.amountNano <= 0n) {
    throw new WalletAdapterError('TON Connect message amount must be positive', 'invalid_address');
  }
  const destination = canonicalizeTonAddress(params.destination);
  return {
    validUntil: params.validUntil ?? Math.floor(Date.now() / 1000) + 300,
    ...(params.network ? { network: params.network } : {}),
    messages: [
      {
        address: destination.friendlyBounceable,
        amount: params.amountNano.toString(),
        payload: params.payloadBase64,
      },
    ],
  };
}

export interface WalletState {
  readonly connected: boolean;
  readonly address: CanonicalTonAddress | null;
  readonly mode: WalletAdapterMode | null;
  readonly connectedWalletName: string | null;
  readonly tonConnectAvailable: boolean;
  readonly error: string | null;
  readonly errorCode: WalletAdapterError['code'] | null;
}

export interface WalletAdapter {
  readonly connected: boolean;
  readonly address: CanonicalTonAddress | null;
  /** Connected TON network chain id: `'-239'` mainnet, `'-3'` testnet, `null` if unknown/disconnected. */
  readonly connectedChain: '-239' | '-3' | null;
  readonly mode: WalletAdapterMode | null;
  readonly tonConnectAvailable: boolean;
  readonly connectedWalletName: string | null;
  readonly state: WalletState;
  connectWatch(input: string): CanonicalTonAddress;
  connectTonConnect(): Promise<CanonicalTonAddress>;
  getWalletOptions(): TonConnectWalletOption[];
  connectWithWalletOption(
    walletId: TonConnectWalletOption['id']
  ): Promise<{ universalLink: string | null; addressPromise: Promise<CanonicalTonAddress> }>;
  restoreTonConnectSession(): Promise<CanonicalTonAddress | null>;
  openOfficialTonConnectModal(lang?: TonConnectUiLanguage): Promise<void>;
  setTonConnectUiLanguage(lang: TonConnectUiLanguage): void;
  onWalletChange(listener: (state: WalletState) => void): () => void;
  disconnect(): void;
  sendTransaction?(tx: TonConnectRequest): Promise<{ boc?: string } | void>;
  cancelPendingTransaction?(): void;
  hasPendingTransaction?(): boolean;
  onChange(listener: () => void): () => void;
}

export interface WalletAdapterOptions {
  win?: unknown;
  manifestUrl?: string;
  provider?: TonConnectBridgeLike | null;
  language?: TonConnectUiLanguage;
}

interface PendingAddressWaiter {
  promise: Promise<CanonicalTonAddress>;
  resolve: (address: CanonicalTonAddress) => void;
  reject: (reason: unknown) => void;
  timer: ReturnType<typeof setTimeout> | null;
  settled: boolean;
}

export class AegisWalletAdapter implements WalletAdapter {
  readonly manifestUrl: string;
  private readonly win: unknown;
  private readonly provider: TonConnectBridgeLike | null;
  private watchAddr: CanonicalTonAddress | null = null;
  private tonAddr: CanonicalTonAddress | null = null;
  private readonly listeners = new Set<() => void>();
  private sdk: TonConnect | null = null;
  private sdkStatusUnsub: (() => void) | null = null;
  private sdkConnected = false;
  private connectedWalletNameValue: string | null = null;
  private connectedChainValue: '-239' | '-3' | null = null;
  private activeWalletOption: TonConnectWalletOption | null = null;
  private lastSdkStatusError: WalletAdapterError | null = null;
  private tonConnectUi: TonConnectUI | null = null;
  private tonConnectUiStatusUnsub: (() => void) | null = null;
  private tonConnectUiPending: Promise<TonConnectUI> | null = null;
  private tonConnectUiConnected = false;
  private tonConnectUiLanguage: TonConnectUiLanguage = 'en';
  private lastUiError: WalletAdapterError | null = null;
  private readonly walletListeners = new Set<(state: WalletState) => void>();
  private readonly pendingConnects = new Set<PendingAddressWaiter>();
  private pendingTxAbort: AbortController | null = null;

  constructor(options: WalletAdapterOptions = {}) {
    this.manifestUrl = options.manifestUrl ?? './tonconnect-manifest.json';
    this.win = options.win;
    this.tonConnectUiLanguage = options.language ?? 'en';
    this.provider =
      'provider' in options
        ? options.provider ?? null
        : detectInjectedTonConnect(options.win);
  }

  get tonConnectAvailable(): boolean {
    return this.provider !== null;
  }

  get connected(): boolean {
    return this.address !== null;
  }

  get address(): CanonicalTonAddress | null {
    return this.tonAddr ?? this.watchAddr;
  }

  get connectedChain(): '-239' | '-3' | null {
    return this.address ? this.connectedChainValue : null;
  }

  get mode(): WalletAdapterMode | null {
    if (this.tonAddr) return 'tonconnect';
    if (this.watchAddr) return 'watch';
    return null;
  }

  get connectedWalletName(): string | null {
    if (!this.address) return null;
    return this.connectedWalletNameValue;
  }

  get state(): WalletState {
    return {
      connected: this.address !== null,
      address: this.address,
      mode: this.mode,
      connectedWalletName: this.connectedWalletName,
      tonConnectAvailable: this.tonConnectAvailable,
      error: this.lastUiError?.message ?? null,
      errorCode: this.lastUiError?.code ?? null,
    };
  }

  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  onWalletChange(listener: (state: WalletState) => void): () => void {
    this.walletListeners.add(listener);
    return () => {
      this.walletListeners.delete(listener);
    };
  }

  private emit(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Listener failures must not break wallet state transitions.
      }
    }
    if (this.walletListeners.size === 0) return;
    const snapshot = this.state;
    for (const listener of this.walletListeners) {
      try {
        listener(snapshot);
      } catch {
        // Listener failures must not break wallet state transitions.
      }
    }
  }

  private getWindowRecord(): Record<string, unknown> | null {
    if (this.win !== undefined) return isRecord(this.win) ? this.win : null;
    if (typeof window !== 'undefined') return isRecord(window) ? (window as unknown as Record<string, unknown>) : null;
    return null;
  }

  private resolveManifestUrl(): string {
    return resolveTonConnectManifestUrl(this.manifestUrl, this.win);
  }

  private applyTonConnectUiOptions(
    ui: TonConnectUI,
    language: TonConnectUiLanguage
  ): void {
    const options: TonConnectUiOptions = {
      language,
      actionsConfiguration: TONCONNECT_ACTIONS_CONFIG,
    };
    try {
      ui.uiOptions = options;
    } catch {
      // Keep the language preference and retry on the next modal open.
    }
  }

  private async createTonConnectUi(
    language: TonConnectUiLanguage
  ): Promise<TonConnectUI> {
    if (typeof window === 'undefined' || typeof document === 'undefined') {
      throw new WalletAdapterError(
        'Official TON Connect modal is only available in a browser environment',
        'unavailable'
      );
    }
    let mod: TonConnectUiModule;
    try {
      mod = await loadTonConnectUiModule();
    } catch (err) {
      throw this.wrapTonConnectError(err, 'Unable to load official TON Connect UI');
    }
    const uiPreferences = {
      theme: mod.THEME.DARK,
      borderRadius: TONCONNECT_UI_THEME_OPTIONS.borderRadius,
      colorsSet: TONCONNECT_UI_THEME_OPTIONS.colorsSet,
    } as UIPreferences;
    const existingSdk = this.sdk;
    const createOptions: TonConnectUiCreateOptions = existingSdk
      ? {
          connector: existingSdk,
          language,
          restoreConnection: false,
          uiPreferences,
          actionsConfiguration: TONCONNECT_ACTIONS_CONFIG,
        }
      : {
          manifestUrl: this.resolveManifestUrl(),
          language,
          restoreConnection: true,
          analytics: { mode: 'off' },
          uiPreferences,
          actionsConfiguration: TONCONNECT_ACTIONS_CONFIG,
        };
    let ui: TonConnectUI;
    try {
      ui = new mod.TonConnectUI(createOptions);
    } catch (err) {
      throw this.wrapTonConnectError(err, 'Unable to initialize official TON Connect UI');
    }
    this.tonConnectUi = ui;
    this.tonConnectUiLanguage = language;
    this.lastUiError = null;
    try {
      this.tonConnectUiStatusUnsub?.();
      this.tonConnectUiStatusUnsub = ui.onStatusChange(
        (wallet) => {
          this.handleTonConnectUiStatusChange(wallet);
        },
        (error) => {
          this.handleTonConnectUiError(error);
        }
      );
    } catch (err) {
      this.tonConnectUi = null;
      throw this.wrapTonConnectError(err, 'Unable to subscribe to official TON Connect UI');
    }
    this.tonConnectUiConnected = Boolean(ui.connected && ui.account);
    if (ui.connected && ui.account) {
      this.handleTonConnectUiStatusChange(ui.wallet as TonConnectUiConnectedWallet);
    }
    return ui;
  }

  private async ensureTonConnectUi(language: TonConnectUiLanguage): Promise<TonConnectUI> {
    if (this.tonConnectUi) return this.tonConnectUi;
    if (this.tonConnectUiPending) return this.tonConnectUiPending;
    const pending = this.createTonConnectUi(language);
    this.tonConnectUiPending = pending;
    try {
      return await pending;
    } finally {
      if (this.tonConnectUiPending === pending) this.tonConnectUiPending = null;
    }
  }

  setTonConnectUiLanguage(lang: TonConnectUiLanguage): void {
    this.tonConnectUiLanguage = lang;
    if (this.tonConnectUi) this.applyTonConnectUiOptions(this.tonConnectUi, lang);
  }

  async openOfficialTonConnectModal(lang?: TonConnectUiLanguage): Promise<void> {
    const language = lang ?? this.tonConnectUiLanguage;
    this.tonConnectUiLanguage = language;
    const ui = await this.ensureTonConnectUi(language);
    if (ui.connected && ui.account) {
      this.handleTonConnectUiStatusChange(ui.wallet as TonConnectUiConnectedWallet);
    }
    this.applyTonConnectUiOptions(ui, language);
    if (this.lastUiError) {
      this.lastUiError = null;
      this.emit();
    }
    try {
      await withTimeout(
        Promise.resolve(ui.openModal()),
        TON_CONNECT_UI_TIMEOUT_MS,
        () =>
          new WalletAdapterError(
            'Official TON Connect modal open timed out',
            'unavailable'
          )
      );
    } catch (err) {
      if (err instanceof WalletAdapterError) throw err;
      throw this.wrapTonConnectError(err, 'Unable to open official TON Connect modal');
    }
  }

  private safeUiDisconnect(ui: TonConnectUI, force = false): void {
    try {
      if (force || ui.connected) {
        const result = ui.disconnect();
        if (result && typeof (result as Promise<void>).catch === 'function') {
          void (result as Promise<void>).catch(() => undefined);
        }
      }
    } catch {
      // Disconnect failures during teardown are ignored.
    }
  }

  private findWalletOptionForName(name: string | null): TonConnectWalletOption | null {
    if (!name) return null;
    const normalized = name.trim().toLowerCase();
    if (!normalized) return null;
    return (
      this.getWalletOptions().find(
        (option) =>
          option.name.toLowerCase() === normalized ||
          option.id === normalized ||
          option.jsBridgeKey?.toLowerCase() === normalized
      ) ?? null
    );
  }

  private handleTonConnectUiStatusChange(wallet: TonConnectUiConnectedWallet | null): void {
    if (!wallet || !wallet.account || !wallet.account.address) {
      const wasUiConnected = this.tonConnectUiConnected;
      this.tonConnectUiConnected = false;
      this.connectedChainValue = null;
      if (!wasUiConnected) return;
      let changed = false;
      if (this.tonAddr) {
        this.tonAddr = null;
        changed = true;
      }
      if (this.connectedWalletNameValue) {
        this.connectedWalletNameValue = null;
        changed = true;
      }
      if (this.activeWalletOption) {
        this.activeWalletOption = null;
        changed = true;
      }
      if (changed) this.emit();
      return;
    }

    let canonical: CanonicalTonAddress;
    try {
      canonical = canonicalizeTonAddress(wallet.account.address);
    } catch (err) {
      const statusError =
        err instanceof WalletAdapterError
          ? err
          : new WalletAdapterError('Invalid TON Connect wallet address', 'invalid_address');
      this.lastUiError = statusError;
      const wasUiConnected = this.tonConnectUiConnected;
      this.tonConnectUiConnected = false;
      this.connectedChainValue = null;
      if (wasUiConnected) {
        if (this.tonAddr) this.tonAddr = null;
        if (this.connectedWalletNameValue) this.connectedWalletNameValue = null;
        if (this.activeWalletOption) this.activeWalletOption = null;
      }
      const ui = this.tonConnectUi;
      if (ui) {
        this.safeUiDisconnect(ui, true);
        try {
          ui.closeModal();
        } catch {
          // Ignore modal close failures while rejecting an invalid wallet.
        }
      }
      this.rejectPendingWaiters(statusError);
      this.emit();
      return;
    }

    this.lastUiError = null;
    this.lastSdkStatusError = null;
    this.tonConnectUiConnected = true;
    this.sdkConnected = false;
    this.tonAddr = canonical;
    this.watchAddr = null;
    this.connectedWalletNameValue = this.resolveWalletName(wallet);
    this.activeWalletOption = this.findWalletOptionForName(this.connectedWalletNameValue);
    this.connectedChainValue =
      normalizeTonConnectChain(wallet.account.chain) ?? extractChainCandidate(wallet);
    this.emit();
    this.resolvePendingWaiters(canonical);
  }

  private handleTonConnectUiError(error: unknown): void {
    this.lastUiError = this.wrapTonConnectError(error, 'TON Connect failed');
    this.emit();
  }

  private isInjectedAvailable(jsBridgeKey?: string): boolean {
    if (!jsBridgeKey) return false;
    const root = this.getWindowRecord();
    if (!root) return false;
    const holder = root[jsBridgeKey];
    if (!isRecord(holder)) return false;
    if ('tonconnect' in holder) {
      const bridge = holder.tonconnect;
      return bridge !== null && bridge !== undefined && bridge !== false;
    }
    return true;
  }

  getWalletOptions(): TonConnectWalletOption[] {
    return TON_CONNECT_WALLET_DEFINITIONS.map((definition) => ({
      id: definition.id,
      name: definition.name,
      bridgeUrl: definition.bridgeUrl,
      universalLink: definition.universalLink,
      ...(definition.jsBridgeKey ? { jsBridgeKey: definition.jsBridgeKey } : {}),
      injectedAvailable: this.isInjectedAvailable(definition.jsBridgeKey),
    }));
  }

  private ensureTonConnect(): TonConnect {
    if (this.sdk) return this.sdk;
    const connector = new TonConnect({
      manifestUrl: this.resolveManifestUrl(),
      storage: createTonConnectStorage(),
      analytics: { mode: 'off' },
    });
    this.sdk = connector;
    this.sdkStatusUnsub = connector.onStatusChange(
      (wallet) => this.handleSdkStatusChange(wallet),
      (error) => this.handleSdkError(error)
    );
    return connector;
  }

  private safeSdkDisconnect(connector: TonConnect): void {
    try {
      if (!connector.connected) return;
      const result = connector.disconnect();
      if (result && typeof (result as Promise<void>).catch === 'function') {
        void (result as Promise<void>).catch(() => undefined);
      }
    } catch {
      // Disconnect failures during teardown are ignored.
    }
  }

  private wrapTonConnectError(err: unknown, context: string): WalletAdapterError {
    if (err instanceof WalletAdapterError) return err;
    const detail = err instanceof Error && err.message ? err.message : '';
    return new WalletAdapterError(detail ? `${context}: ${detail}` : context, 'connect_failed');
  }

  private mapAppNameToWalletName(appName: string): string {
    const normalized = appName.trim().toLowerCase();
    const matched = TON_CONNECT_WALLET_DEFINITIONS.find(
      (definition) =>
        definition.id === normalized ||
        (definition.jsBridgeKey && definition.jsBridgeKey.toLowerCase() === normalized)
    );
    return matched ? matched.name : appName.trim();
  }

  private resolveWalletName(wallet: TonConnectWallet | null): string {
    const device = wallet && isRecord(wallet) ? (wallet as { device?: unknown }).device : undefined;
    const appName =
      isRecord(device) && typeof device.appName === 'string' ? device.appName : '';
    if (appName) {
      const mapped = this.mapAppNameToWalletName(appName);
      if (mapped) return mapped;
    }
    if (this.activeWalletOption) return this.activeWalletOption.name;
    return appName || 'TON Connect';
  }

  private readProviderWalletName(): string | null {
    if (!this.provider) return null;
    const record = this.provider as unknown as Record<string, unknown>;
    if (typeof record.name === 'string' && record.name.trim()) return record.name.trim();
    if (isRecord(record.wallet)) {
      const nested = record.wallet;
      if (typeof nested.name === 'string' && nested.name.trim()) return nested.name.trim();
      if (isRecord(nested.device) && typeof nested.device.appName === 'string') {
        return this.mapAppNameToWalletName(nested.device.appName);
      }
    }
    if (isRecord(record.device) && typeof record.device.appName === 'string') {
      return this.mapAppNameToWalletName(record.device.appName);
    }
    if (typeof record.appName === 'string' && record.appName.trim()) {
      return this.mapAppNameToWalletName(record.appName);
    }
    return null;
  }

  private createPendingWaiter(timeoutMs: number): PendingAddressWaiter {
    let resolveFn!: (address: CanonicalTonAddress) => void;
    let rejectFn!: (reason: unknown) => void;
    const promise = new Promise<CanonicalTonAddress>((resolve, reject) => {
      resolveFn = resolve;
      rejectFn = reject;
    });
    const waiter: PendingAddressWaiter = {
      promise,
      resolve: resolveFn,
      reject: rejectFn,
      timer: null,
      settled: false,
    };
    waiter.timer = setTimeout(() => {
      this.settlePendingWaiter(
        waiter,
        false,
        new WalletAdapterError('Timed out waiting for TON Connect wallet approval', 'connect_failed')
      );
    }, timeoutMs);
    const maybeUnref = waiter.timer as unknown as { unref?: () => void };
    if (maybeUnref && typeof maybeUnref.unref === 'function') maybeUnref.unref();
    this.pendingConnects.add(waiter);
    return waiter;
  }

  private settlePendingWaiter(
    waiter: PendingAddressWaiter,
    success: boolean,
    value: unknown
  ): void {
    if (waiter.settled) return;
    waiter.settled = true;
    if (waiter.timer !== null) {
      clearTimeout(waiter.timer);
      waiter.timer = null;
    }
    this.pendingConnects.delete(waiter);
    if (success) {
      waiter.resolve(value as CanonicalTonAddress);
    } else {
      waiter.reject(value);
    }
  }

  private cancelPendingWaiter(waiter: PendingAddressWaiter): void {
    if (waiter.settled) return;
    waiter.settled = true;
    if (waiter.timer !== null) {
      clearTimeout(waiter.timer);
      waiter.timer = null;
    }
    this.pendingConnects.delete(waiter);
  }

  private resolvePendingWaiters(address: CanonicalTonAddress): void {
    for (const waiter of Array.from(this.pendingConnects)) {
      this.settlePendingWaiter(waiter, true, address);
    }
  }

  private rejectPendingWaiters(error: WalletAdapterError): void {
    for (const waiter of Array.from(this.pendingConnects)) {
      this.settlePendingWaiter(waiter, false, error);
    }
  }

  private handleSdkStatusChange(wallet: TonConnectWallet | null): void {
    if (!wallet || !wallet.account || !wallet.account.address) {
      const wasSdkConnected = this.sdkConnected;
      this.sdkConnected = false;
      this.connectedChainValue = null;
      let changed = false;
      if (wasSdkConnected && this.tonAddr) {
        this.tonAddr = null;
        changed = true;
      }
      if (wasSdkConnected && this.connectedWalletNameValue) {
        this.connectedWalletNameValue = null;
        changed = true;
      }
      if (changed) this.emit();
      this.rejectPendingWaiters(
        new WalletAdapterError(
          'TON Connect wallet disconnected before connection completed',
          'connect_failed'
        )
      );
      return;
    }

    let canonical: CanonicalTonAddress;
    try {
      canonical = canonicalizeTonAddress(wallet.account.address);
    } catch (err) {
      const statusError =
        err instanceof WalletAdapterError
          ? err
          : new WalletAdapterError('Invalid TON Connect wallet address', 'invalid_address');
      this.lastSdkStatusError = statusError;
      this.sdkConnected = false;
      this.connectedChainValue = null;
      let changed = false;
      if (this.tonAddr) {
        this.tonAddr = null;
        changed = true;
      }
      if (this.connectedWalletNameValue) {
        this.connectedWalletNameValue = null;
        changed = true;
      }
      if (changed) this.emit();
      this.rejectPendingWaiters(statusError);
      if (this.sdk) this.safeSdkDisconnect(this.sdk);
      return;
    }

    this.lastSdkStatusError = null;
    this.tonAddr = canonical;
    this.watchAddr = null;
    this.sdkConnected = true;
    this.connectedWalletNameValue = this.resolveWalletName(wallet);
    this.connectedChainValue =
      normalizeTonConnectChain(wallet.account.chain) ?? extractChainCandidate(wallet);
    this.emit();
    this.resolvePendingWaiters(canonical);
  }

  private handleSdkError(error: unknown): void {
    this.rejectPendingWaiters(this.wrapTonConnectError(error, 'TON Connect failed'));
  }

  /** Enters Basechain watch/test mode with a validated canonical address. */
  connectWatch(input: string): CanonicalTonAddress {
    const canonical = canonicalizeTonAddress(input);
    this.watchAddr = canonical;
    this.tonAddr = null;
    this.sdkConnected = false;
    this.tonConnectUiConnected = false;
    this.connectedWalletNameValue = null;
    this.connectedChainValue = null;
    this.activeWalletOption = null;
    this.lastUiError = null;
    this.emit();
    return canonical;
  }

  private readProviderAccount(): string | null {
    if (!this.provider) return null;
    if (this.provider.connected === false && !this.provider.account) return null;
    return extractAddressCandidate(this.provider.account);
  }

  async connectTonConnect(): Promise<CanonicalTonAddress> {
    const provider = this.provider;
    if (!provider) {
      throw new WalletAdapterError(
        'No injected TON Connect provider detected (watch mode remains available)',
        'unavailable'
      );
    }
    try {
      let result: unknown;
      if (typeof provider.connect === 'function') {
        result = await provider.connect({ manifestUrl: this.manifestUrl });
      } else if (typeof provider.restoreConnection === 'function') {
        result = await provider.restoreConnection();
      } else if (typeof provider.openModal === 'function') {
        result = await provider.openModal();
      } else {
        throw new WalletAdapterError(
          'Injected TON wallet provider exposes no connect entrypoint',
          'unsupported'
        );
      }
      const candidate =
        extractAddressCandidate(result) ??
        extractAddressCandidate(provider.account) ??
        this.readProviderAccount();
      if (!candidate) {
        throw new WalletAdapterError(
          'TON Connect provider did not return an address; complete connection and try again',
          'connect_failed'
        );
      }
      const canonical = canonicalizeTonAddress(candidate);
      this.tonAddr = canonical;
      this.watchAddr = null;
      this.sdkConnected = false;
      this.tonConnectUiConnected = false;
      this.connectedWalletNameValue = this.readProviderWalletName();
      this.connectedChainValue =
        extractChainCandidate(result) ??
        extractChainCandidate(provider.account) ??
        extractChainCandidate(provider);
      this.lastUiError = null;
      this.emit();
      return canonical;
    } catch (err) {
      if (err instanceof WalletAdapterError) throw err;
      throw new WalletAdapterError(
        err instanceof Error ? `TON Connect failed: ${err.message}` : 'TON Connect failed',
        'connect_failed'
      );
    }
  }

  async connectWithWalletOption(
    walletId: TonConnectWalletOption['id']
  ): Promise<{ universalLink: string | null; addressPromise: Promise<CanonicalTonAddress> }> {
    const option = this.getWalletOptions().find((candidate) => candidate.id === walletId);
    if (!option) {
      throw new WalletAdapterError(
        `Unsupported TON Connect wallet option: ${String(walletId)}`,
        'unsupported'
      );
    }

    let connector: TonConnect;
    try {
      connector = this.ensureTonConnect();
    } catch (err) {
      throw this.wrapTonConnectError(err, 'Unable to initialize TON Connect');
    }

    this.lastSdkStatusError = null;
    this.lastUiError = null;
    this.activeWalletOption = option;

    if (connector.connected) {
      try {
        await connector.disconnect();
      } catch {
        // Ignore disconnect errors while switching wallets.
      }
      this.sdkConnected = false;
      this.connectedWalletNameValue = null;
      this.connectedChainValue = null;
      if (this.tonAddr) {
        this.tonAddr = null;
        this.emit();
      }
    }

    // Reject any previous pending connect attempt before starting a new one.
    this.rejectPendingWaiters(
      new WalletAdapterError(
        'TON Connect request superseded by a new wallet selection',
        'connect_failed'
      )
    );

    const waiter = this.createPendingWaiter(TON_CONNECT_TIMEOUT_MS);
    let universalLink: string | null = null;
    try {
      if (option.injectedAvailable && option.jsBridgeKey) {
        connector.connect({ jsBridgeKey: option.jsBridgeKey });
        universalLink = null;
      } else {
        const link = connector.connect({
          bridgeUrl: option.bridgeUrl,
          universalLink: option.universalLink,
        });
        universalLink = typeof link === 'string' ? link : null;
      }
    } catch (err) {
      this.cancelPendingWaiter(waiter);
      if (err instanceof WalletAdapterError) throw err;
      throw this.wrapTonConnectError(err, 'TON Connect failed');
    }

    return { universalLink, addressPromise: waiter.promise };
  }

  async restoreTonConnectSession(): Promise<CanonicalTonAddress | null> {
    if (
      !this.tonConnectUi &&
      typeof window !== 'undefined' &&
      typeof document !== 'undefined' &&
      hasStoredTonConnectBridgeConnection()
    ) {
      try {
        await this.ensureTonConnectUi(this.tonConnectUiLanguage);
      } catch {
        // Fall back to headless SDK restoration if the official UI cannot initialize.
      }
    }
    const ui = this.tonConnectUi;
    if (ui) {
      const restoreTimeoutError = new WalletAdapterError(
        'TON Connect session restore timed out',
        'unavailable'
      );
      let restoreTimedOut = false;
      try {
        await withTimeout(
          Promise.resolve(ui.connectionRestored),
          TON_CONNECT_UI_TIMEOUT_MS,
          () => restoreTimeoutError
        );
      } catch (err) {
        if (err === restoreTimeoutError) restoreTimedOut = true;
        // The UI connector may fail to restore; inspect its current account below.
      }
      if (restoreTimedOut) return null;
      if (this.lastUiError) {
        const uiError = this.lastUiError;
        this.lastUiError = null;
        throw uiError;
      }
      const uiAccount = ui.account;
      if (uiAccount && uiAccount.address) {
        let uiCanonical: CanonicalTonAddress;
        try {
          uiCanonical = canonicalizeTonAddress(uiAccount.address);
        } catch (err) {
          const error =
            err instanceof WalletAdapterError
              ? err
              : new WalletAdapterError('Restored TON Connect wallet address is invalid', 'invalid_address');
          this.lastUiError = error;
          this.tonConnectUiConnected = false;
          this.tonAddr = null;
          this.sdkConnected = false;
          this.connectedWalletNameValue = null;
          this.connectedChainValue = null;
          this.activeWalletOption = null;
          this.emit();
          this.safeUiDisconnect(ui, true);
          throw error;
        }
        const alreadyAdopted =
          this.tonConnectUiConnected &&
          this.tonAddr !== null &&
          this.tonAddr.raw === uiCanonical.raw;
        const previousName = this.connectedWalletNameValue;
        this.tonAddr = uiCanonical;
        this.watchAddr = null;
        this.sdkConnected = false;
        this.tonConnectUiConnected = true;
        this.connectedWalletNameValue = ui.wallet
          ? this.resolveWalletName(ui.wallet as TonConnectWallet)
          : this.connectedWalletNameValue ?? 'TON Connect';
        this.activeWalletOption = this.findWalletOptionForName(this.connectedWalletNameValue);
        this.connectedChainValue =
          normalizeTonConnectChain(uiAccount.chain) ?? extractChainCandidate(uiAccount);
        if (!alreadyAdopted || previousName !== this.connectedWalletNameValue) this.emit();
        return uiCanonical;
      }
    }

    let connector: TonConnect;
    try {
      connector = this.ensureTonConnect();
    } catch {
      return null;
    }
    this.lastSdkStatusError = null;
    try {
      await connector.restoreConnection();
    } catch {
      return this.sdkConnected && this.tonAddr ? this.tonAddr : null;
    }

    if (this.lastSdkStatusError) {
      const error = this.lastSdkStatusError;
      this.lastSdkStatusError = null;
      throw error;
    }

    const account = connector.account;
    if (!account || !account.address) {
      return this.sdkConnected && this.tonAddr ? this.tonAddr : null;
    }

    let canonical: CanonicalTonAddress;
    try {
      canonical = canonicalizeTonAddress(account.address);
    } catch (err) {
      this.tonAddr = null;
      this.sdkConnected = false;
      this.connectedWalletNameValue = null;
      this.connectedChainValue = null;
      this.emit();
      this.safeSdkDisconnect(connector);
      if (err instanceof WalletAdapterError) throw err;
      throw new WalletAdapterError('Restored TON Connect wallet address is invalid', 'invalid_address');
    }

    const alreadyAdopted =
      this.sdkConnected && this.tonAddr !== null && this.tonAddr.raw === canonical.raw;
    const previousName = this.connectedWalletNameValue;
    this.tonAddr = canonical;
    this.watchAddr = null;
    this.sdkConnected = true;
    this.connectedWalletNameValue = connector.wallet
      ? this.resolveWalletName(connector.wallet)
      : this.connectedWalletNameValue ?? 'TON Connect';
    this.connectedChainValue =
      normalizeTonConnectChain(account.chain) ?? extractChainCandidate(account);
    if (!alreadyAdopted || previousName !== this.connectedWalletNameValue) this.emit();
    return canonical;
  }

  disconnect(): void {
    const provider = this.provider;
    const previousTonAddr = this.tonAddr;
    const sdk = this.sdk;
    const ui = this.tonConnectUi;
    const wasSdkConnected = this.sdkConnected || (sdk ? sdk.connected : false);
    const wasUiConnected = this.tonConnectUiConnected || (ui ? ui.connected : false);

    this.pendingTxAbort?.abort();
    this.pendingTxAbort = null;
    this.watchAddr = null;
    this.tonAddr = null;
    this.sdkConnected = false;
    this.tonConnectUiConnected = false;
    this.connectedWalletNameValue = null;
    this.connectedChainValue = null;
    this.activeWalletOption = null;
    this.lastSdkStatusError = null;
    this.lastUiError = null;
    this.rejectPendingWaiters(new WalletAdapterError('Wallet disconnected', 'not_connected'));

    if (previousTonAddr && provider && typeof provider.disconnect === 'function') {
      try {
        void Promise.resolve(provider.disconnect()).catch(() => undefined);
      } catch {
        // Ignore provider disconnect failures.
      }
    }
    if (wasSdkConnected && sdk) this.safeSdkDisconnect(sdk);
    if (wasUiConnected && ui) this.safeUiDisconnect(ui);
    if (ui) {
      try {
        ui.closeModal();
      } catch {
        // Ignore modal close failures during disconnect.
      }
    }
    this.emit();
  }

  /** Returns true while an in-flight transaction request is pending. */
  hasPendingTransaction(): boolean {
    return this.pendingTxAbort !== null;
  }

  /** Cancels an in-flight transaction request and dismisses its wallet prompt. */
  cancelPendingTransaction(): void {
    const controller = this.pendingTxAbort;
    this.pendingTxAbort = null;
    if (!controller) return;
    try {
      controller.abort();
    } catch {
      // Abort listeners must not prevent clearing pending UI state.
    }
    const ui = this.tonConnectUi;
    if (ui) {
      try {
        if (typeof ui.closeModal === 'function') ui.closeModal();
      } catch {
        // Ignore modal close failures while cancelling.
      }
    }
  }

  private awaitSendWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const cancelledError = (): WalletAdapterError =>
        new WalletAdapterError('Transaction request cancelled', 'connect_failed');
      const settleCancelled = (): void => {
        // Keep a handler attached so a late wallet rejection stays handled.
        promise.then(
          () => undefined,
          () => undefined
        );
        reject(cancelledError());
      };
      if (signal.aborted) {
        settleCancelled();
        return;
      }
      const onAbort = (): void => {
        signal.removeEventListener('abort', onAbort);
        settleCancelled();
      };
      signal.addEventListener('abort', onAbort, { once: true });
      promise.then(
        (value) => {
          signal.removeEventListener('abort', onAbort);
          resolve(value);
        },
        (err) => {
          signal.removeEventListener('abort', onAbort);
          if (signal.aborted) reject(cancelledError());
          else reject(err);
        }
      );
    });
  }

  async sendTransaction(tx: TonConnectRequest): Promise<{ boc?: string } | void> {
    const previousController = this.pendingTxAbort;
    if (previousController) {
      try {
        previousController.abort();
      } catch {
        // Superseded request cancellation is best-effort.
      }
    }
    const controller = new AbortController();
    this.pendingTxAbort = controller;
    const signal = controller.signal;
    try {
      if (
        !this.tonConnectUi &&
        this.sdkConnected &&
        this.sdk &&
        this.tonAddr &&
        typeof window !== 'undefined' &&
        typeof document !== 'undefined'
      ) {
        try {
          await this.ensureTonConnectUi(this.tonConnectUiLanguage);
        } catch {
          // Fall back to headless SDK sending if the official UI cannot initialize.
        }
      }
      if (signal.aborted) {
        throw new WalletAdapterError('Transaction request cancelled', 'connect_failed');
      }
      if (this.tonConnectUi?.connected) {
        try {
          const uiOptions = {
            ...TONCONNECT_ACTIONS_CONFIG,
            signal,
          } as unknown as ActionConfiguration;
          const sendPromise = this.tonConnectUi.sendTransaction(
            tx as SendTransactionRequest,
            uiOptions
          );
          const result = await this.awaitSendWithAbort(sendPromise, signal);
          if (isRecord(result) && typeof result.boc === 'string') {
            return { boc: result.boc };
          }
          return undefined;
        } catch (err) {
          if (signal.aborted) {
            throw new WalletAdapterError('Transaction request cancelled', 'connect_failed');
          }
          if (err instanceof WalletAdapterError) throw err;
          throw this.wrapTonConnectError(err, 'TON Connect transaction failed');
        }
      }
      if (this.sdkConnected && this.sdk && this.tonAddr) {
        try {
          const sendPromise = this.sdk.sendTransaction(tx as SendTransactionRequest, {
            signal,
          });
          const result = await this.awaitSendWithAbort(sendPromise, signal);
          if (isRecord(result) && typeof result.boc === 'string') {
            return { boc: result.boc };
          }
          return undefined;
        } catch (err) {
          if (signal.aborted) {
            throw new WalletAdapterError('Transaction request cancelled', 'connect_failed');
          }
          if (err instanceof WalletAdapterError) throw err;
          throw this.wrapTonConnectError(err, 'TON Connect transaction failed');
        }
      }
      if (!this.tonAddr || !this.provider || typeof this.provider.sendTransaction !== 'function') {
        throw new WalletAdapterError(
          'TON Connect wallet is not connected or cannot send transactions',
          'not_connected'
        );
      }
      try {
        const sendPromise = Promise.resolve(this.provider.sendTransaction(tx));
        const result = await this.awaitSendWithAbort(sendPromise, signal);
        if (isRecord(result) && typeof result.boc === 'string') {
          return { boc: result.boc };
        }
        return undefined;
      } catch (err) {
        if (signal.aborted) {
          throw new WalletAdapterError('Transaction request cancelled', 'connect_failed');
        }
        if (err instanceof WalletAdapterError) throw err;
        throw this.wrapTonConnectError(err, 'TON Connect transaction failed');
      }
    } finally {
      if (this.pendingTxAbort === controller) this.pendingTxAbort = null;
    }
  }
}

export function createWalletAdapter(options: WalletAdapterOptions = {}): AegisWalletAdapter {
  return new AegisWalletAdapter(options);
}
