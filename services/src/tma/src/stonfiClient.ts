/**
 * Aegis TON-PQ — STON.fi DEX client for non-custodial TMA token swaps.
 *
 * Uses the official `@ston-fi/sdk` (router + pTON contracts from `dexFactory`)
 * together with the live, key-free STON.fi REST API:
 *   - POST https://api.ston.fi/v1/swap/simulate (quote / min ask / gas)
 *   - GET  https://api.ston.fi/v1/routers/{address} (router type lookup)
 *
 * The SDK `Client` resolves jetton wallet addresses through STON.fi's public
 * `/v1/jetton/{address}/address` endpoint (no paid RPC / API key required).
 *
 * Pure data/transaction module: Node-safe, zero DOM APIs, zero API keys.
 */

import './bufferShim';
import { Address, Cell, type ContractProvider, type SenderArguments } from '@ton/core';
import { Client, dexFactory, fromUnits, toUnits } from '@ston-fi/sdk';

export type StonFiTokenId = 'GRAM' | 'USDT' | 'tsTON' | 'STON';

export interface StonFiToken {
  readonly symbol: StonFiTokenId;
  readonly legacySymbol: string;
  readonly name: string;
  readonly address: string;
  readonly decimals: number;
  readonly isNative: boolean;
}

export const STONFI_TOKENS: Readonly<Record<StonFiTokenId, StonFiToken>> = {
  GRAM: {
    symbol: 'GRAM',
    legacySymbol: 'TON',
    name: 'Gram',
    address: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c',
    decimals: 9,
    isNative: true,
  },
  USDT: {
    symbol: 'USDT',
    legacySymbol: 'USDT',
    name: 'Tether USD',
    address: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
    decimals: 6,
    isNative: false,
  },
  tsTON: {
    symbol: 'tsTON',
    legacySymbol: 'tsTON',
    name: 'Tonstakers TON',
    address: 'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav',
    decimals: 9,
    isNative: false,
  },
  STON: {
    symbol: 'STON',
    legacySymbol: 'STON',
    name: 'STON.fi',
    address: 'EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO',
    decimals: 9,
    isNative: false,
  },
};

export const STONFI_ATTRIBUTION = 'Powered by STON.fi SDK';

/**
 * Canonical raw (`0:<64 hex>`) STON.fi Mainnet router allowlist, captured from
 * the live official `GET https://api.ston.fi/v1/routers` endpoint and the live
 * `/v1/swap/simulate` responses across all six GRAM/USDT/tsTON pairs.
 * Covers v1.0, v2.1 and v2.2 CPI / StableSwap / WeightedStableSwap /
 * WeightedConstProduct routers. Any quote or transaction referencing a router
 * outside this set is rejected fail-closed.
 */
export const OFFICIAL_STONFI_ROUTER_ALLOWLIST: ReadonlySet<string> = new Set<string>([
  // v1.0 ConstantProduct
  '0:779dcc815138d9500e449c5291e7f12738c23d575b5310000f6a253bd607384e', // EQB3ncyBUTjZUA5EnFKR5_EnOMI9V1tTEAAPaiU71gc4TiUt
  // v2.1 ConstantProduct
  '0:6333b0763ca6bcd883caad415b30568a7900c51933119ebbd8d539a9b42ecac7', // EQBjM7B2PKa82IPKrUFbMFaKeQDFGTMRnrvY1TmptC7Kxz7B
  '0:e2d5e594dc7596b2df28c18f0e32ad83cfd9c92441d444ecdaf11fbfc0419bf3', // EQDi1eWU3HWWst8owY8OMq2Dz9nJJEHUROza8R-_wEGb8yu6
  '0:b191855071f5cac3db89f8c32dbadbd1d82bb40d509915f2cd069e8dc1780ef2', // EQCxkYVQcfXKw9uJ-MMtutvR2Cu0DVCZFfLNBp6NwXgO8vQY
  '0:3263694143a46c55ef3c08a4e6787dc1596b14096bbbba040d69fe64c0b0d802', // EQAyY2lBQ6RsVe88CKTmeH3BWWsUCWu7ugQNaf5kwLDYAoKt
  '0:a1a113a9b9433872937a211cea353ae43fd8956476281e0c4c0010d5536f2f95', // EQChoROpuUM4cpN6IRzqNTrkP9iVZHYoHgxMABDVU28vlUiG
  '0:20111179b6facd9f400cd91aebbe4f8cbad18feb464bef46c93eeaaf093198fb', // EQAgERF5tvrNn0AM2Rrrvk-MutGP60ZL70bJPuqvCTGY-17_
  '0:5012b262d031e0298b1e207b6b424e0de4240b0abdd7630910204c341cdb38ef', // EQBQErJi0DHgKYseIHtrQk4N5CQLCr3XYwkQIEw0HNs470OG
  '0:014fd182c8323ad026c2e1ceae4b7dc7143c1aa9de8c75d8b0208c3b0974e035', // EQABT9GCyDI60CbC4c6uS33HFDwaqd6MddiwIIw7CXTgNR3A
  '0:7392a00de15898752db8943d9f14f7bca1d1e7dab5247cc61b109f3c10128101', // EQBzkqAN4ViYdS24lD2fFPe8odHn2rUkfMYbEJ88EBKBAS1b
  '0:f0ca38239d35c954f8d78e2dce3ed52295c0a371e19540e2c6c2bf7fb112e322', // EQDwyjgjnTXJVPjXji3OPtUilcCjceGVQOLGwr9_sRLjImfG
  '0:8274d9a3e106cd8eb83f3ccf89244f81f5ffdccd72e4626aceecff54900eadb7', // EQCCdNmj4QbNjrg_PM-JJE-B9f_czXLkYmrO7P9UkA6tt95m
  '0:d36f5c354c2a2116a9cd7323ebadb6c1250740c303e7f036c2a1a4947744b94f', // EQDTb1w1TCohFqnNcyPrrbbBJQdAwwPn8DbCoaSUd0S5T4fB
  '0:13bcefc15df905a1c397865bded351197ec8b2163a15fb493d08b9a9830b7356', // EQATvO_BXfkFocOXhlve01EZfsiyFjoV-0k9CLmpgwtzVtcN
  '0:429752403644e932927d37795992d3cca69d9bb517b6bd5c07a27d256bc89b46', // EQBCl1JANkTpMpJ9N3lZktPMpp2btRe2vVwHon0la8ibRied
  '0:91830b856cf451ed31a87642706e3881b4db5bd217f324896257ee6463a94aaf', // EQCRgwuFbPRR7TGodkJwbjiBtNtb0hfzJIliV-5kY6lKr_18
  '0:c16148f92843d442b6e3edd6bbe36518248793f505390b674ab22d7649d437ca', // EQDBYUj5KEPUQrbj7da742UYJIeT9QU5C2dKsi12SdQ3yh9a
  '0:598fb9e15cd841e0ef6b4429f8a864bcd8365a3d43e5c8cda4e99adbbd0d63dc', // EQBZj7nhXNhB4O9rRCn4qGS82DZaPUPlyM2k6ZrbvQ1j3Ge7
  '0:a9b98b6ae799e193060398be0e5a3b2b758cbcde08f9ff8f673514390ab3cecd', // EQCpuYtq55nhkwYDmL4OWjsrdYy83gj5_49nNRQ5CrPOze49
  // v2.2 ConstantProduct
  '0:1061b9dbd4418ad166fc9a4def116e2f6c74f2bfb70e71f2653d643ceffebfa9', // EQAQYbnb1EGK0Wb8mk3vEW4vbHTyv7cOcfJlPWQ87_6_qfzR
  '0:031053133270be82ee6fd94d1963c0186868403a4f537040a0d533aab805b7af', // EQADEFMTMnC-gu5v2U0ZY8AYaGhAOk9TcECg1TOquAW3r-IE
  '0:834fd7424f9da975fb0b356d1eeaa3f94f7720abb338520ef6ce419880fd7bb6', // EQCDT9dCT52pdfsLNW0e6qP5T3cgq7M4Ug72zkGYgP17tsWD
  '0:22bf722ec5803a64612e9ce819493b8c0736e98f045b5b0d3df96b04fa2a8a28', // EQAiv3IuxYA6ZGEunOgZSTuMBzbpjwRbWw09-WsE-iqKKMrK
  '0:a2ca9a0158d2043e56ab069d3851e3f2123e731f46431f1b9136a275590c7714', // EQCiypoBWNIEPlarBp04UePyEj5zH0ZDHxuRNqJ1WQx3FCY-
  '0:d0ea3e77ab6d47b99b70ea87259bbcf82d4d9c1ba4b638abe9492307e78f1dee', // EQDQ6j53q21HuZtw6oclm7z4LU2cG6S2OKvpSSMH548d7kJT
  '0:50fd4050bd1f6bc948ca0f08a3b688b2ca06b65a5fb2266e98f2097493e1c387', // EQBQ_UBQvR9ryUjKDwijtoiyyga2Wl-yJm6Y8gl0k-HDh_5x
  '0:320fb3bc0af55d47c00425cafde9f1c8d627c5ab6d52f1032dd5cce2e487c93f', // EQAyD7O8CvVdR8AEJcr96fHI1ifFq21S8QMt1czi5IfJPyfA
  '0:b1d070c9fc3c4bc43490c9fb04a8723c46ceb99f282f766783f516bbad8d7939', // EQCx0HDJ_DxLxDSQyfsEqHI8Rs65nygvdmeD9Ra7rY15OWN8
  '0:c03f27bb1c03c0025e165e9cf98ce09d85fd87f61f50924cd143ee8ae6eb22b9', // EQDAPye7HAPAAl4WXpz5jOCdhf2H9h9QkkzRQ-6K5usiuQeC
  '0:f1fbe8d453d3d4b4796d3d8657ef0773222d123d8dca67c9ef3acd2266f40977', // EQDx--jUU9PUtHltPYZX7wdzIi0SPY3KZ8nvOs0iZvQJd6Ql
  '0:720032f945ad9d95dacc48172d81f4a6d97d96d4feb53555b64580dbf1e24d24', // EQByADL5Ra2dldrMSBctgfSm2X2W1P61NVW2RYDb8eJNJGx6
  '0:42b6537b672f7aab1fb7c87d188b857448db50fbc45b85868db3ae4c0b81f07e', // EQBCtlN7Zy96qx-3yH0Yi4V0SNtQ-8RbhYaNs65MC4Hwfq31
  '0:92e1411ae546892f33b2c8a89ea90390d8ff4cfbb917a643b91e73f706fdb9d1', // EQCS4UEa5UaJLzOyyKieqQOQ2P9M-7kXpkO5HnP3Bv250cN3
  '0:e1e681cfbdf4703eed9b3910460a82c43b859064a2f87e4e430f583275e346f6', // EQDh5oHPvfRwPu2bORBGCoLEO4WQZKL4fk5DD1gydeNG9oEH
  '0:6280c9db638354d6ec1dbf37abb55e66bffc88ef6f3647e7df5bb5d91563c455', // EQBigMnbY4NU1uwdvzertV5mv_yI7282R-ffW7XZFWPEVRDG
  '0:091b9a7264f58489088c54975fedb0d18112f383a411e7ba8a791b0eacc3be9d', // EQAJG5pyZPWEiQiMVJdf7bDRgRLzg6QR57qKeRsOrMO-ncZN
  '0:70a4118401bf8d823531a66011020565f02e05ff91ac5f1677769b00d6acd07a', // EQBwpBGEAb-NgjUxpmARAgVl8C4F_5GsXxZ3dpsA1qzQerNl
  '0:a2cfbe05095da5625bc53c46212f726a97c5b020eed0bdbbd84fe2d01f44a6b4', // EQCiz74FCV2lYlvFPEYhL3Jql8WwIO7QvbvYT-LQH0SmtCgI
  '0:baee8dbed94cd1d5c245ad418be4cece0272e01bca18fed1da4e01a647adcb40', // EQC67o2-2UzR1cJFrUGL5M7OAnLgG8oY_tHaTgGmR63LQNV-
  // v2.2 StableSwap
  '0:e49dcb89dbaecfcb71262f65c037b62c48d40c52ef2ef861ec5bd8d5963707f1', // EQDkncuJ267Py3EmL2XAN7YsSNQMUu8u-GHsW9jVljcH8fr5
  '0:52357ff99928a4055b6d5a121a21bd1ff23254edf2fa92fcb2155a6977b75644', // EQBSNX_5mSikBVttWhIaIb0f8jJU7fL6kvyyFVppd7dWRO6M
  '0:6a8024ddaed4a877be94adc39e00b4a22c2a775ae348150050bf28e395032fc0', // EQBqgCTdrtSod76UrcOeALSiLCp3WuNIFQBQvyjjlQMvwLkc
  // v2.2 WeightedStableSwap
  '0:632bf92363947f0e8c9345f7f5d3d57316b4a5285082fe038e58832dc84bc272', // EQBjK_kjY5R_DoyTRff109VzFrSlKFCC_gOOWIMtyEvCcv2J
  '0:e079b10c03acab888ed231f7c4eb90c8540f6bcd24667c657f832df294884b89', // EQDgebEMA6yriI7SMffE65DIVA9rzSRmfGV_gy3ylIhLicY8
  '0:0657dbf0d75b4a5b640e09809712621dcae7ccde9e427dc807718f4d8a204b7d', // EQAGV9vw11tKW2QOCYCXEmIdyufM3p5CfcgHcY9NiiBLfZGH
  '0:33d43d195221bff570b28eb275fb14f1f829e69d0dc9dcb30a43bb194ebf9794', // EQAz1D0ZUiG_9XCyjrJ1-xTx-CnmnQ3J3LMKQ7sZTr-XlNZP
  // v2.2 WeightedConstProduct
  '0:029f5ea6f4ead9fa6c35f3a33836522954ff136f7aba495f5a5fc3634a055f25', // EQACn16m9OrZ-mw186M4NlIpVP8Tb3q6SV9aX8NjSgVfJTo9
  '0:222d5ebbec1807357114b832770b0f0ae563a22523bceb187c610ab62ed84912', // EQAiLV677BgHNXEUuDJ3Cw8K5WOiJSO86xh8YQq2LthJEoED
  // v2.2 ConstantProduct (additional)
  '0:f5d6cb8792b3bfd4c6f9208758171e593f2dfc32e1e8787c7a740f9045a0fcc3', // EQD11suHkrO_1Mb5IIdYFx5ZPy38MuHoeHx6dA-QRaD8w0UJ
  '0:2c6b9a7f516c540da53d9fd6e8dc202fdb144dacd16369d866ef425001eb1d56', // EQAsa5p_UWxUDaU9n9bo3CAv2xRNrNFjadhm70JQAesdVt_5
  '0:5df6f7d67e7e8c3aa0581046057b216a962398967d739c59257e9f01d36ce54b', // EQBd9vfWfn6MOqBYEEYFeyFqliOYln1znFklfp8B02zlS_Lq
]);

/**
 * Canonical raw (`0:<64 hex>`) official STON.fi Mainnet pTON master allowlist:
 * v1.0 pTON (`EQCM3B12...`) and v2.1 pTON (`EQBnGWMC...`) used by all
 * v2.1/v2.2 routers returned by the live official API.
 */
export const OFFICIAL_STONFI_PTON_ALLOWLIST: ReadonlySet<string> = new Set<string>([
  '0:8cdc1d7640ad5ee326527fc1ad0514f468b30dc84b0173f0e155f451b4e11f7c', // EQCM3B12QK1e4yZSf8GtBRT0aLMNyEsBc_DhVfRRtOEffLez (pTON v1.0)
  '0:671963027f7f85659ab55b821671688601cdcf1ee674fc7fbbb1a776a18d34a3', // EQBnGWMCf3-FZZq1W4IWcWiGAc3PHuZ0_H-7sad2oY00o83S (pTON v2.1)
]);

/** Hard cap for STON.fi `forward_gas` (1.5 GRAM in nanoTON). */
export const MAX_FORWARD_GAS_NANO = 1_500_000_000n;

/** Maximum age of a simulated quote accepted by `buildStonFiSwapTx` (seconds). */
export const MAX_STONFI_QUOTE_AGE_SEC = 90;

/** Hard cap for STON.fi v2 referral fee in basis points (100 bps = 1.0%). */
export const MAX_STONFI_REFERRAL_BPS = 100;

declare const __VITE_STONFI_REFERRAL_ADDRESS__: string | undefined;
declare const __VITE_STONFI_REFERRAL_BPS__: string | undefined;

export type StonFiReferralEnv = Readonly<
  Record<string, string | number | undefined>
>;

export interface StonFiReferralConfig {
  /** Canonical Basechain (wc=0) bounceable URL-safe referral address. */
  readonly address: string;
  /** Referral fee in basis points (integer in 1..=100). */
  readonly bps: number;
  /** Non-enumerable alias for callers using SDK-style naming. */
  readonly referralAddress?: string;
  /** Non-enumerable alias for callers using SDK-style naming. */
  readonly referralBps?: number;
}

function readStonFiReferralEnvValue(
  key: 'VITE_STONFI_REFERRAL_ADDRESS' | 'VITE_STONFI_REFERRAL_BPS'
): unknown {
  try {
    const defined =
      key === 'VITE_STONFI_REFERRAL_ADDRESS'
        ? typeof __VITE_STONFI_REFERRAL_ADDRESS__ === 'string'
          ? __VITE_STONFI_REFERRAL_ADDRESS__
          : undefined
        : typeof __VITE_STONFI_REFERRAL_BPS__ === 'string'
          ? __VITE_STONFI_REFERRAL_BPS__
          : undefined;
    if (typeof defined === 'string' && defined.length > 0) return defined;
  } catch {
    // Ignore unresolved build-time constants outside Vite.
  }
  const globals = globalThis as unknown as Record<string, unknown>;
  for (const globalKey of [key, `__${key}__`]) {
    const value = globals[globalKey];
    if (typeof value === 'string' || typeof value === 'number') return value;
  }
  if (typeof process !== 'undefined' && process.env) {
    const value = process.env[key];
    if (typeof value === 'string') return value;
  }
  return undefined;
}

function parseStonFiReferralBps(raw: unknown): number | null {
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || !Number.isInteger(raw)) return null;
    return raw;
  }
  if (typeof raw !== 'string') return null;
  if (!/^\d+$/.test(raw)) return null;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed)) return null;
  return parsed;
}

/**
 * Resolves optional STON.fi swap referral configuration from environment
 * values (`VITE_STONFI_REFERRAL_ADDRESS`, `VITE_STONFI_REFERRAL_BPS`).
 * Returns `undefined` when unset, explicitly disabled (`bps === 0`), or when
 * either value is malformed/out of range — never throws, so swaps stay usable.
 */
export function resolveStonFiReferralConfig(
  env?: StonFiReferralEnv | null
): StonFiReferralConfig | undefined {
  if (env !== undefined && (env === null || typeof env !== 'object')) return undefined;
  const rawAddress =
    env !== undefined ? env.VITE_STONFI_REFERRAL_ADDRESS : readStonFiReferralEnvValue('VITE_STONFI_REFERRAL_ADDRESS');
  const rawBps =
    env !== undefined ? env.VITE_STONFI_REFERRAL_BPS : readStonFiReferralEnvValue('VITE_STONFI_REFERRAL_BPS');

  if (
    typeof rawAddress !== 'string' ||
    rawAddress.length === 0 ||
    rawAddress.trim() !== rawAddress
  ) {
    return undefined;
  }

  const bps = parseStonFiReferralBps(rawBps);
  if (bps === null || bps === 0) return undefined;
  if (bps < 1 || bps > MAX_STONFI_REFERRAL_BPS) return undefined;

  let normalizedAddress: string;
  try {
    const parsed = parseBasechainAddress(rawAddress, 'referralAddress');
    normalizedAddress = parsed.toString({ bounceable: true, urlSafe: true });
  } catch {
    return undefined;
  }

  const config: StonFiReferralConfig = {
    address: normalizedAddress,
    bps,
  };
  Object.defineProperties(config, {
    referralAddress: { value: normalizedAddress, enumerable: false },
    referralBps: { value: bps, enumerable: false },
  });
  return config;
}

export interface StonFiSwapSimulation {
  offerToken: StonFiTokenId;
  askToken: StonFiTokenId;
  offerAmount: number;
  offerUnits: string;
  askAmount: number;
  askUnits: string;
  minAskAmount: number;
  minAskUnits: string;
  swapRate: number;
  priceImpactPct: number;
  feePct: number;
  feeUnits: string;
  forwardGasNano: string;
  estimatedGasTon: number;
  routerAddress: string;
  routerMajorVersion: number;
  routerMinorVersion: number;
  ptonMasterAddress: string;
  ptonVersion: string;
  poolAddress: string;
  slippagePct: number;
  simulatedAtSec: number;
}

/** TON Connect `messages[0]` shape: Basechain (wc=0) friendly address, nanoTON string, base64 BOC payload. */
export interface StonFiTonConnectMessage {
  address: string;
  amount: string;
  payload: string;
}

const STONFI_API_BASE = 'https://api.ston.fi';
const SIMULATE_PATH = '/v1/swap/simulate';
const ROUTERS_PATH = '/v1/routers';
const DEFAULT_SIMULATE_TIMEOUT_MS = 6000;
const ROUTER_LOOKUP_TIMEOUT_MS = 6000;
const ROUTER_TYPE_TTL_MS = 5 * 60 * 1000;
const DEFAULT_SLIPPAGE_PCT = 1.0;
const MIN_SLIPPAGE_PCT = 0.1;
const MAX_SLIPPAGE_PCT = 15;
const MIN_PRICE_IMPACT_FRACTION = -0.99;
const MAX_PRICE_IMPACT_FRACTION = 1.0;
const SWAP_RATE_RELATIVE_TOLERANCE = 0.01;
const SLIPPAGE_ROUNDING_EPSILON_PCT = 1e-9;
const SDK_CLIENT_ENDPOINT = 'https://toncenter.com/api/v2/jsonRPC';

/** Clamp a requested slippage percentage into the supported STON.fi range. */
export function clampStonFiSlippagePct(slippagePct: number): number {
  return Math.min(MAX_SLIPPAGE_PCT, Math.max(MIN_SLIPPAGE_PCT, slippagePct));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireRecord(value: unknown, field: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`Invalid ${field}: expected an object`);
  return value;
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new Error(`Invalid ${field}: expected a non-empty string`);
  }
  return value;
}

function parseIntegerNumber(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw new Error(`Invalid ${field}: expected a non-negative integer`);
  }
  return value;
}

function parseIntegerString(value: unknown, field: string): bigint {
  if (typeof value !== 'string' || !/^\d+$/.test(value)) {
    throw new Error(`Invalid ${field}: expected a non-negative integer string`);
  }
  return BigInt(value);
}

function parsePositiveIntegerString(value: unknown, field: string): bigint {
  const parsed = parseIntegerString(value, field);
  if (parsed <= 0n) throw new Error(`Invalid ${field}: expected a positive integer string`);
  return parsed;
}

function parseDecimalString(value: unknown, field: string, allowNegative = false): number {
  const pattern = allowNegative ? /^-?\d+(?:\.\d+)?$/ : /^\d+(?:\.\d+)?$/;
  if (typeof value !== 'string' || !pattern.test(value)) {
    throw new Error(
      `Invalid ${field}: expected a ${allowNegative ? '' : 'non-negative '}decimal string`
    );
  }
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) throw new Error(`Invalid ${field}: value is not finite`);
  return parsed;
}

function parseAddress(value: unknown, field: string): Address {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new Error(`Invalid ${field}: expected a TON address string`);
  }
  try {
    return Address.parse(value);
  } catch {
    throw new Error(`Invalid ${field}: not a valid TON address`);
  }
}

function parseBasechainAddress(value: unknown, field: string): Address {
  const parsed = parseAddress(value, field);
  if (parsed.workChain !== 0) {
    throw new Error(`Invalid ${field}: expected a Basechain (wc=0) address`);
  }
  return parsed;
}

function lookupToken(value: unknown, field: string): StonFiToken {
  if (value === 'GRAM' || value === 'USDT' || value === 'tsTON' || value === 'STON') {
    return STONFI_TOKENS[value];
  }
  throw new Error(`Unsupported ${field}: expected one of GRAM, USDT, tsTON, STON`);
}

function assertSupportedRouterVersion(majorVersion: number, minorVersion: number): void {
  const supported =
    (majorVersion === 1 && minorVersion === 0) ||
    (majorVersion === 2 && (minorVersion === 1 || minorVersion === 2));
  if (!supported) {
    throw new Error(`Unsupported STON.fi router version ${majorVersion}.${minorVersion}`);
  }
}

/**
 * Fail-closed verification that the router and pTON master are canonical raw
 * addresses from the official STON.fi Mainnet allowlists.
 */
function assertOfficialStonFiContracts(
  routerAddress: Address,
  ptonMasterAddress: Address
): void {
  const routerRaw = routerAddress.toRawString();
  if (!OFFICIAL_STONFI_ROUTER_ALLOWLIST.has(routerRaw)) {
    throw new Error(
      `Untrusted STON.fi router address (not in official mainnet allowlist): ${routerRaw}`
    );
  }
  const ptonRaw = ptonMasterAddress.toRawString();
  if (!OFFICIAL_STONFI_PTON_ALLOWLIST.has(ptonRaw)) {
    throw new Error(
      `Untrusted STON.fi pTON master address (not in official mainnet allowlist): ${ptonRaw}`
    );
  }
}

/** Verify the attached forward gas is positive and capped at 1.5 GRAM. */
function assertSafeForwardGas(forwardGas: bigint, field: string): void {
  if (forwardGas <= 0n) {
    throw new Error(`Invalid ${field}: expected a positive integer string`);
  }
  if (forwardGas > MAX_FORWARD_GAS_NANO) {
    throw new Error(
      `Invalid ${field}: exceeds MAX_FORWARD_GAS_NANO (${MAX_FORWARD_GAS_NANO} nanoTON)`
    );
  }
}

/** Verify `offerUnits` equals the independently computed units for `offerAmount`. */
function assertOfferUnitsMatchAmount(
  offerUnits: bigint,
  offerAmount: number,
  token: StonFiToken,
  fieldPrefix: string
): void {
  if (
    typeof offerAmount !== 'number' ||
    !Number.isFinite(offerAmount) ||
    offerAmount <= 0
  ) {
    throw new Error(`Invalid ${fieldPrefix}Amount: expected a finite positive number`);
  }
  const computedUnits = toUnits(
    numberToPlainDecimalString(offerAmount),
    token.decimals
  );
  if (offerUnits !== computedUnits) {
    throw new Error(
      `Invalid ${fieldPrefix}Units: does not match ${fieldPrefix}Amount ${offerAmount} for ${token.symbol} decimals (${token.decimals})`
    );
  }
}

/**
 * Reject sandwich-drain quotes: `minAskUnits` must be positive and at least
 * the worst-case output implied by the maximum slippage (+0.5% rounding guard).
 */
function assertSafeMinAskUnits(params: {
  field: string;
  minAskUnits: bigint;
  askUnits: bigint;
  maxSlippagePct: number;
}): void {
  const { field, minAskUnits, askUnits, maxSlippagePct } = params;
  if (minAskUnits <= 0n) {
    throw new Error(`Invalid ${field}: expected a positive integer string`);
  }
  if (minAskUnits > askUnits) {
    throw new Error(`Invalid ${field}: exceeds ask units`);
  }
  if (
    typeof maxSlippagePct !== 'number' ||
    !Number.isFinite(maxSlippagePct) ||
    maxSlippagePct <= 0 ||
    maxSlippagePct > MAX_SLIPPAGE_PCT
  ) {
    throw new Error(
      `Invalid slippage tolerance: expected 0 < slippagePct <= ${MAX_SLIPPAGE_PCT}`
    );
  }
  const remainingBps = BigInt(Math.floor((100 - maxSlippagePct - 0.5) * 100));
  const floor = (askUnits * remainingBps) / 10_000n;
  if (minAskUnits < floor) {
    throw new Error(
      `Invalid ${field}: below maximum slippage floor (minAskUnits=${minAskUnits}, floor=${floor}, maxSlippagePct=${maxSlippagePct})`
    );
  }
}

function isAbortError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null || !('name' in err)) return false;
  const name = (err as { name?: unknown }).name;
  return name === 'AbortError';
}

/** Expand a finite positive JS number (including scientific notation) to a plain decimal string. */
function numberToPlainDecimalString(value: number): string {
  const text = String(value);
  const match = /^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match) throw new Error(`Unable to convert numeric value ${text} to a decimal string`);
  const integerPart = match[1];
  const fractionPart = match[2] ?? '';
  const exponent = match[3] ? Number.parseInt(match[3], 10) : 0;
  const digits = integerPart + fractionPart;
  const pointIndex = integerPart.length + exponent;
  if (pointIndex <= 0) return `0.${'0'.repeat(-pointIndex)}${digits}`;
  if (pointIndex >= digits.length) return `${digits}${'0'.repeat(pointIndex - digits.length)}`;
  return `${digits.slice(0, pointIndex)}.${digits.slice(pointIndex)}`;
}

/** Shift a plain decimal string left by `places` digits (for percentage -> fraction conversion). */
function shiftDecimalLeft(plain: string, places: number): string {
  const [integerPart, fractionPart = ''] = plain.split('.');
  const digits = integerPart + fractionPart;
  const pointIndex = integerPart.length - places;
  let nextInteger: string;
  let nextFraction: string;
  if (pointIndex <= 0) {
    nextInteger = '0';
    nextFraction = `${'0'.repeat(-pointIndex)}${digits}`;
  } else if (pointIndex >= digits.length) {
    nextInteger = `${digits}${'0'.repeat(pointIndex - digits.length)}`;
    nextFraction = '';
  } else {
    nextInteger = digits.slice(0, pointIndex);
    nextFraction = digits.slice(pointIndex);
  }
  nextInteger = nextInteger.replace(/^0+(?=\d)/, '');
  nextFraction = nextFraction.replace(/0+$/, '');
  return nextFraction ? `${nextInteger}.${nextFraction}` : nextInteger;
}

/** Multiply a plain decimal string by 100 without float drift. */
function multiplyDecimalStringBy100(value: string): string {
  const negative = value.startsWith('-');
  const unsigned = negative ? value.slice(1) : value;
  const [integerPart, fractionPart = ''] = unsigned.split('.');
  const digits = integerPart + fractionPart;
  const pointIndex = integerPart.length + 2;
  const shifted =
    pointIndex >= digits.length
      ? `${digits}${'0'.repeat(pointIndex - digits.length)}`
      : `${digits.slice(0, pointIndex)}.${digits.slice(pointIndex)}`;
  return negative ? `-${shifted}` : shifted;
}

function fractionStringToPct(value: string, field: string, allowNegative = false): number {
  const pct = Number(multiplyDecimalStringBy100(value));
  if (!Number.isFinite(pct) || (!allowNegative && pct < 0)) {
    throw new Error(`Invalid ${field}: cannot convert to percentage`);
  }
  return pct;
}

interface StonFiRouterLike {
  getSwapTonToJettonTxParams(
    provider: ContractProvider,
    params: {
      userWalletAddress: string;
      proxyTon: unknown;
      askJettonAddress: string;
      offerAmount: bigint;
      minAskAmount: bigint;
      referralAddress?: string;
      referralValue?: number;
      forwardGasAmount: bigint;
    }
  ): Promise<SenderArguments>;
  getSwapJettonToTonTxParams(
    provider: ContractProvider,
    params: {
      userWalletAddress: string;
      offerJettonAddress: string;
      proxyTon: unknown;
      offerAmount: bigint;
      minAskAmount: bigint;
      referralAddress?: string;
      referralValue?: number;
      forwardGasAmount: bigint;
    }
  ): Promise<SenderArguments>;
  getSwapJettonToJettonTxParams(
    provider: ContractProvider,
    params: {
      userWalletAddress: string;
      offerJettonAddress: string;
      askJettonAddress: string;
      offerAmount: bigint;
      minAskAmount: bigint;
      referralAddress?: string;
      referralValue?: number;
      forwardGasAmount: bigint;
    }
  ): Promise<SenderArguments>;
}

interface RouterTypeCacheEntry {
  fetchedAt: number;
  routerType: string;
}

const routerTypeCache = new Map<string, RouterTypeCacheEntry>();
let stonFiSdkClient: Client | undefined;

function getStonFiSdkClient(): Client {
  if (!stonFiSdkClient) {
    stonFiSdkClient = new Client({
      endpoint: SDK_CLIENT_ENDPOINT,
      timeout: 6000,
    });
  }
  return stonFiSdkClient;
}

async function resolveRouterType(simulation: StonFiSwapSimulation): Promise<string | undefined> {
  // Router v1 uses DEX.v1 directly; routerType is only needed for v2 router classes.
  if (simulation.routerMajorVersion === 1) return undefined;

  const cached = routerTypeCache.get(simulation.routerAddress);
  if (cached && Date.now() - cached.fetchedAt < ROUTER_TYPE_TTL_MS) return cached.routerType;

  const fetchImpl = globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch is unavailable for STON.fi router lookup');
  }

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, ROUTER_LOOKUP_TIMEOUT_MS);

  let raw: string;
  try {
    const response = await fetchImpl(`${STONFI_API_BASE}${ROUTERS_PATH}/${encodeURIComponent(simulation.routerAddress)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    raw = await response.text();
    if (!response.ok) {
      throw new Error(`STON.fi router lookup failed (HTTP ${response.status})`);
    }
  } catch (err) {
    if (timedOut || isAbortError(err)) {
      throw new Error(`STON.fi router lookup timed out after ${ROUTER_LOOKUP_TIMEOUT_MS} ms`);
    }
    if (err instanceof Error && err.message.startsWith('STON.fi router lookup')) throw err;
    throw new Error(`STON.fi router lookup failed: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    clearTimeout(timer);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('STON.fi router lookup returned invalid JSON');
  }

  const root = requireRecord(parsed, 'router lookup response');
  const router = requireRecord(root.router, 'router lookup response router');
  const majorVersion = parseIntegerNumber(router.major_version, 'router.major_version');
  const minorVersion = parseIntegerNumber(router.minor_version, 'router.minor_version');
  if (
    majorVersion !== simulation.routerMajorVersion ||
    minorVersion !== simulation.routerMinorVersion
  ) {
    throw new Error('STON.fi router lookup version does not match the swap simulation');
  }

  const expectedRouterAddress = parseBasechainAddress(
    simulation.routerAddress,
    'simulation.routerAddress'
  );
  const routerAddress = parseBasechainAddress(router.address, 'router.address');
  if (!routerAddress.equals(expectedRouterAddress)) {
    throw new Error('STON.fi router lookup returned a different router address');
  }

  const expectedPtonMaster = parseBasechainAddress(
    simulation.ptonMasterAddress,
    'simulation.ptonMasterAddress'
  );
  const ptonMaster = parseBasechainAddress(router.pton_master_address, 'router.pton_master_address');
  if (!ptonMaster.equals(expectedPtonMaster)) {
    throw new Error('STON.fi router lookup pTON master does not match the swap simulation');
  }

  const routerType = requireString(router.router_type, 'router.router_type');
  routerTypeCache.set(simulation.routerAddress, { fetchedAt: Date.now(), routerType });
  return routerType;
}

/**
 * Simulate a STON.fi swap using the live key-free REST API.
 * `offerAmount` is expressed in whole token units (e.g. 10 for 10 GRAM / 10 USDT).
 */
export async function simulateStonFiSwap(params: {
  offerToken: StonFiTokenId;
  askToken: StonFiTokenId;
  offerAmount: number;
  slippagePct?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  referralAddress?: string;
  referralBps?: number;
  referral?: StonFiReferralConfig | null;
  network?: 'mainnet' | 'testnet';
}): Promise<StonFiSwapSimulation> {
  if (!isRecord(params)) throw new Error('simulateStonFiSwap params are required');
  if (params.network !== undefined && params.network !== 'mainnet') {
    throw new Error('STON.fi live swap API is only available on mainnet');
  }
  const offer = lookupToken(params.offerToken, 'offerToken');
  const ask = lookupToken(params.askToken, 'askToken');
  if (offer.symbol === ask.symbol) {
    throw new Error('offerToken and askToken must be different');
  }

  const offerAmountInput = params.offerAmount;
  if (
    typeof offerAmountInput !== 'number' ||
    !Number.isFinite(offerAmountInput) ||
    offerAmountInput <= 0
  ) {
    throw new Error('offerAmount must be a finite positive number');
  }

  let requestedSlippagePct = params.slippagePct ?? DEFAULT_SLIPPAGE_PCT;
  if (typeof requestedSlippagePct !== 'number' || !Number.isFinite(requestedSlippagePct)) {
    throw new Error('slippagePct must be a finite number');
  }
  requestedSlippagePct = clampStonFiSlippagePct(requestedSlippagePct);

  const timeoutMs = params.timeoutMs ?? DEFAULT_SIMULATE_TIMEOUT_MS;
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error('timeoutMs must be a finite positive number');
  }

  const fetchImpl = params.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch is unavailable; pass fetchImpl');
  }

  const offerUnitsBig = toUnits(numberToPlainDecimalString(offerAmountInput), offer.decimals);
  if (offerUnitsBig <= 0n) {
    throw new Error('offerAmount is too small for the offer token decimals');
  }
  const offerUnits = offerUnitsBig.toString();
  const slippageTolerance = shiftDecimalLeft(numberToPlainDecimalString(requestedSlippagePct), 2);

  const hasExplicitReferral =
    params.referralAddress !== undefined ||
    params.referralBps !== undefined ||
    (params.referral !== undefined && params.referral !== null);
  const envReferral = hasExplicitReferral ? undefined : resolveStonFiReferralConfig();
  const rawReferralAddress =
    params.referralAddress ?? params.referral?.address ?? envReferral?.address;
  const rawReferralBps =
    params.referralBps ?? params.referral?.bps ?? envReferral?.bps;

  let referralAddress: string | undefined;
  let referralFeeBps: number | undefined;
  if (rawReferralAddress !== undefined) {
    const referral = parseBasechainAddress(rawReferralAddress, 'referralAddress');
    referralAddress = referral.toString({ bounceable: true, urlSafe: true });
  }
  if (rawReferralBps !== undefined) {
    if (
      typeof rawReferralBps !== 'number' ||
      !Number.isInteger(rawReferralBps) ||
      rawReferralBps < 1 ||
      rawReferralBps > MAX_STONFI_REFERRAL_BPS
    ) {
      throw new Error(
        `Invalid referralBps: expected an integer in 1..${MAX_STONFI_REFERRAL_BPS}`
      );
    }
    referralFeeBps = rawReferralBps;
  }
  if (!referralAddress) referralFeeBps = undefined;

  const url = new URL(`${STONFI_API_BASE}${SIMULATE_PATH}`);
  url.searchParams.set('offer_address', offer.address);
  url.searchParams.set('ask_address', ask.address);
  url.searchParams.set('units', offerUnits);
  url.searchParams.set('slippage_tolerance', slippageTolerance);
  if (referralAddress) {
    url.searchParams.set('referral_address', referralAddress);
    if (referralFeeBps !== undefined) {
      url.searchParams.set('referral_fee_bps', String(referralFeeBps));
    }
  }

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  let raw: string;
  try {
    const response = await fetchImpl(url.toString(), {
      method: 'POST',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    raw = await response.text();
    if (!response.ok) {
      let detail = raw.trim().slice(0, 200);
      try {
        const errorJson: unknown = JSON.parse(raw);
        if (isRecord(errorJson)) {
          const message = errorJson.error ?? errorJson.message ?? errorJson.detail;
          if (typeof message === 'string' && message.trim().length > 0) {
            detail = message.trim().slice(0, 200);
          }
        }
      } catch {
        // Non-JSON error body: keep raw text detail.
      }
      throw new Error(`STON.fi swap simulate failed (HTTP ${response.status})${detail ? `: ${detail}` : ''}`);
    }
  } catch (err) {
    if (timedOut || isAbortError(err)) {
      throw new Error(`STON.fi swap simulate timed out after ${timeoutMs} ms`);
    }
    if (err instanceof Error && err.message.startsWith('STON.fi ')) throw err;
    throw new Error(
      `STON.fi swap simulate request failed: ${err instanceof Error ? err.message : String(err)}`
    );
  } finally {
    clearTimeout(timer);
  }

  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    throw new Error('STON.fi swap simulate returned invalid JSON');
  }

  const body = requireRecord(json, 'simulate response');

  const routerAddressRaw = requireString(body.router_address, 'router_address');
  const routerAddress = parseBasechainAddress(routerAddressRaw, 'router_address');
  const routerRaw = requireRecord(body.router, 'router');
  if (routerRaw.address !== undefined) {
    const routerInnerAddress = parseBasechainAddress(routerRaw.address, 'router.address');
    if (!routerInnerAddress.equals(routerAddress)) {
      throw new Error('Invalid router.address: does not match router_address');
    }
  }

  const routerMajorVersion = parseIntegerNumber(routerRaw.major_version, 'router.major_version');
  const routerMinorVersion = parseIntegerNumber(routerRaw.minor_version, 'router.minor_version');
  assertSupportedRouterVersion(routerMajorVersion, routerMinorVersion);

  const ptonMasterAddress = requireString(routerRaw.pton_master_address, 'router.pton_master_address');
  const ptonMasterAddressParsed = parseBasechainAddress(
    ptonMasterAddress,
    'router.pton_master_address'
  );
  assertOfficialStonFiContracts(routerAddress, ptonMasterAddressParsed);
  const ptonVersion = requireString(routerRaw.pton_version, 'router.pton_version');

  const poolAddress = requireString(body.pool_address, 'pool_address');
  parseBasechainAddress(poolAddress, 'pool_address');

  if (body.offer_address !== undefined) {
    const responseOffer = parseBasechainAddress(body.offer_address, 'offer_address');
    if (!responseOffer.equals(parseBasechainAddress(offer.address, 'offer token address'))) {
      throw new Error('Invalid offer_address: does not match offerToken');
    }
  }
  if (body.ask_address !== undefined) {
    const responseAsk = parseBasechainAddress(body.ask_address, 'ask_address');
    if (!responseAsk.equals(parseBasechainAddress(ask.address, 'ask token address'))) {
      throw new Error('Invalid ask_address: does not match askToken');
    }
  }

  if (body.offer_units !== undefined) {
    const responseOfferUnits = parsePositiveIntegerString(body.offer_units, 'offer_units');
    if (responseOfferUnits !== offerUnitsBig) {
      throw new Error('Invalid offer_units: does not match requested swap units');
    }
  }

  const askUnitsBig = parsePositiveIntegerString(body.ask_units, 'ask_units');
  const minAskUnitsBig = parsePositiveIntegerString(body.min_ask_units, 'min_ask_units');
  if (minAskUnitsBig > askUnitsBig) {
    throw new Error('Invalid min_ask_units: exceeds ask_units');
  }

  const askAmount = Number(fromUnits(askUnitsBig, ask.decimals));
  const minAskAmount = Number(fromUnits(minAskUnitsBig, ask.decimals));
  const offerAmount = Number(fromUnits(offerUnitsBig, offer.decimals));
  if (!Number.isFinite(askAmount) || askAmount <= 0) {
    throw new Error('Invalid ask_units: amount is not a finite positive number');
  }
  if (!Number.isFinite(minAskAmount) || minAskAmount <= 0) {
    throw new Error('Invalid min_ask_units: amount is not a finite positive number');
  }
  if (!Number.isFinite(offerAmount) || offerAmount <= 0) {
    throw new Error('Invalid offer_units: amount is not a finite positive number');
  }

  const swapRate = parseDecimalString(body.swap_rate, 'swap_rate');
  if (swapRate <= 0) throw new Error('Invalid swap_rate: expected a positive number');
  const expectedSwapRate = askAmount / offerAmount;
  if (
    !Number.isFinite(expectedSwapRate) ||
    expectedSwapRate <= 0 ||
    Math.abs(swapRate - expectedSwapRate) >
      Math.max(1e-9, expectedSwapRate * SWAP_RATE_RELATIVE_TOLERANCE)
  ) {
    throw new Error(
      `Invalid swap_rate: ${swapRate} does not match ask_units/offer_units ratio ${expectedSwapRate}`
    );
  }

  const priceImpactRaw = requireString(body.price_impact, 'price_impact');
  const priceImpactFraction = parseDecimalString(priceImpactRaw, 'price_impact', true);
  if (
    !Number.isFinite(priceImpactFraction) ||
    priceImpactFraction <= MIN_PRICE_IMPACT_FRACTION ||
    priceImpactFraction >= MAX_PRICE_IMPACT_FRACTION
  ) {
    throw new Error(
      `Invalid price_impact: expected a fraction strictly between ${MIN_PRICE_IMPACT_FRACTION} and ${MAX_PRICE_IMPACT_FRACTION} (got ${priceImpactRaw})`
    );
  }
  const priceImpactPct = fractionStringToPct(priceImpactRaw, 'price_impact', true);

  const feePercentRaw = requireString(body.fee_percent, 'fee_percent');
  parseDecimalString(feePercentRaw, 'fee_percent');
  const feePct = fractionStringToPct(feePercentRaw, 'fee_percent');

  const feeUnits = parseIntegerString(body.fee_units, 'fee_units').toString();

  const gasParams = requireRecord(body.gas_params, 'gas_params');
  const forwardGasBig = parsePositiveIntegerString(gasParams.forward_gas, 'gas_params.forward_gas');
  assertSafeForwardGas(forwardGasBig, 'gas_params.forward_gas');
  const estimatedGasConsumptionBig = parseIntegerString(
    gasParams.estimated_gas_consumption,
    'gas_params.estimated_gas_consumption'
  );
  const estimatedGasTon = Number(fromUnits(estimatedGasConsumptionBig, 9));
  if (!Number.isFinite(estimatedGasTon) || estimatedGasTon < 0) {
    throw new Error('Invalid gas_params.estimated_gas_consumption');
  }

  if (body.slippage_tolerance !== undefined) {
    const toleranceRaw = requireString(body.slippage_tolerance, 'slippage_tolerance');
    const toleranceFraction = parseDecimalString(toleranceRaw, 'slippage_tolerance');
    if (toleranceFraction <= 0) {
      throw new Error('Invalid slippage_tolerance: expected a positive number');
    }
    const responseSlippagePct = fractionStringToPct(toleranceRaw, 'slippage_tolerance');
    if (!Number.isFinite(responseSlippagePct) || responseSlippagePct <= 0) {
      throw new Error('Invalid slippage_tolerance');
    }
    if (responseSlippagePct > requestedSlippagePct + SLIPPAGE_ROUNDING_EPSILON_PCT) {
      throw new Error(
        `Invalid slippage_tolerance: response ${responseSlippagePct}% exceeds requested slippage ${requestedSlippagePct}%`
      );
    }
  }
  assertSafeMinAskUnits({
    field: 'min_ask_units',
    minAskUnits: minAskUnitsBig,
    askUnits: askUnitsBig,
    maxSlippagePct: requestedSlippagePct,
  });
  assertOfferUnitsMatchAmount(offerUnitsBig, offerAmount, offer, 'offer');

  return {
    offerToken: offer.symbol,
    askToken: ask.symbol,
    offerAmount,
    offerUnits,
    askAmount,
    askUnits: askUnitsBig.toString(),
    minAskAmount,
    minAskUnits: minAskUnitsBig.toString(),
    swapRate,
    priceImpactPct,
    feePct,
    feeUnits,
    forwardGasNano: forwardGasBig.toString(),
    estimatedGasTon,
    routerAddress: routerAddress.toString({ bounceable: true, urlSafe: true }),
    routerMajorVersion,
    routerMinorVersion,
    ptonMasterAddress: ptonMasterAddressParsed.toString({
      bounceable: true,
      urlSafe: true,
    }),
    ptonVersion,
    poolAddress: parseBasechainAddress(poolAddress, 'pool_address').toString({
      bounceable: true,
      urlSafe: true,
    }),
    slippagePct: requestedSlippagePct,
    simulatedAtSec: Math.floor(Date.now() / 1000),
  };
}

/**
 * Build a real STON.fi swap message using `@ston-fi/sdk` router/pTON contracts,
 * ready for TON Connect `sendTransaction({ messages: [message] })`.
 */
export async function buildStonFiSwapTx(params: {
  simulation: StonFiSwapSimulation;
  userWalletAddress: string;
  referralAddress?: string;
  referralBps?: number;
  /** SDK v2 naming alias for `referralBps` (0..100 BPS). */
  referralValue?: number;
  referral?: StonFiReferralConfig | null;
  /** Caller-requested maximum slippage percentage; simulation must not exceed it. */
  maxSlippagePct?: number;
  /** Alias for `maxSlippagePct`. */
  requestedSlippagePct?: number;
  /** Alias for `maxSlippagePct`. */
  slippagePct?: number;
  network?: 'mainnet' | 'testnet';
}): Promise<StonFiTonConnectMessage> {
  if (!isRecord(params)) throw new Error('buildStonFiSwapTx params are required');
  if (params.network !== undefined && params.network !== 'mainnet') {
    throw new Error('STON.fi live swap API is only available on mainnet');
  }
  const simulation = params.simulation;
  if (!isRecord(simulation)) throw new Error('simulation is required');

  const offer = lookupToken(simulation.offerToken, 'simulation.offerToken');
  const ask = lookupToken(simulation.askToken, 'simulation.askToken');
  if (offer.symbol === ask.symbol) {
    throw new Error('simulation offerToken and askToken must be different');
  }

  const userAddress = parseBasechainAddress(params.userWalletAddress, 'userWalletAddress');
  const routerAddress = parseBasechainAddress(simulation.routerAddress, 'simulation.routerAddress');
  const ptonMasterAddress = parseBasechainAddress(
    simulation.ptonMasterAddress,
    'simulation.ptonMasterAddress'
  );
  assertOfficialStonFiContracts(routerAddress, ptonMasterAddress);
  parseBasechainAddress(simulation.poolAddress, 'simulation.poolAddress');
  requireString(simulation.ptonVersion, 'simulation.ptonVersion');

  const routerMajorVersion = parseIntegerNumber(
    simulation.routerMajorVersion,
    'simulation.routerMajorVersion'
  );
  const routerMinorVersion = parseIntegerNumber(
    simulation.routerMinorVersion,
    'simulation.routerMinorVersion'
  );
  assertSupportedRouterVersion(routerMajorVersion, routerMinorVersion);

  const offerUnits = parsePositiveIntegerString(simulation.offerUnits, 'simulation.offerUnits');
  assertOfferUnitsMatchAmount(offerUnits, simulation.offerAmount, offer, 'simulation.offer');
  const askUnits = parsePositiveIntegerString(simulation.askUnits, 'simulation.askUnits');
  const minAskUnits = parsePositiveIntegerString(simulation.minAskUnits, 'simulation.minAskUnits');
  if (minAskUnits > askUnits) {
    throw new Error('Invalid simulation.minAskUnits: exceeds askUnits');
  }
  if (
    typeof simulation.slippagePct !== 'number' ||
    !Number.isFinite(simulation.slippagePct) ||
    simulation.slippagePct <= 0 ||
    simulation.slippagePct > MAX_SLIPPAGE_PCT
  ) {
    throw new Error(
      `Invalid simulation.slippagePct: expected 0 < slippagePct <= ${MAX_SLIPPAGE_PCT}`
    );
  }
  const requestedMaxSlippageRaw =
    params.maxSlippagePct ?? params.requestedSlippagePct ?? params.slippagePct;
  let effectiveMaxSlippagePct = simulation.slippagePct;
  if (requestedMaxSlippageRaw !== undefined) {
    if (
      typeof requestedMaxSlippageRaw !== 'number' ||
      !Number.isFinite(requestedMaxSlippageRaw) ||
      requestedMaxSlippageRaw <= 0 ||
      requestedMaxSlippageRaw > MAX_SLIPPAGE_PCT
    ) {
      throw new Error(
        `Invalid requested max slippage: expected 0 < maxSlippagePct <= ${MAX_SLIPPAGE_PCT}`
      );
    }
    if (simulation.slippagePct > requestedMaxSlippageRaw + SLIPPAGE_ROUNDING_EPSILON_PCT) {
      throw new Error(
        `Invalid simulation.slippagePct: ${simulation.slippagePct}% exceeds requested max slippage ${requestedMaxSlippageRaw}%`
      );
    }
    effectiveMaxSlippagePct = simulation.slippagePct;
  }
  assertSafeMinAskUnits({
    field: 'simulation.minAskUnits',
    minAskUnits,
    askUnits,
    maxSlippagePct: effectiveMaxSlippagePct,
  });
  const forwardGas = parsePositiveIntegerString(
    simulation.forwardGasNano,
    'simulation.forwardGasNano'
  );
  assertSafeForwardGas(forwardGas, 'simulation.forwardGasNano');

  const nowSec = Math.floor(Date.now() / 1000);
  if (
    typeof simulation.simulatedAtSec !== 'number' ||
    !Number.isFinite(simulation.simulatedAtSec) ||
    simulation.simulatedAtSec <= 0
  ) {
    throw new Error('Invalid simulation.simulatedAtSec: expected a positive Unix timestamp');
  }
  if (nowSec - simulation.simulatedAtSec > MAX_STONFI_QUOTE_AGE_SEC) {
    throw new Error(
      `Stale STON.fi swap quote: simulatedAtSec is older than ${MAX_STONFI_QUOTE_AGE_SEC} seconds`
    );
  }
  if (simulation.simulatedAtSec > nowSec + 5) {
    throw new Error('Invalid simulation.simulatedAtSec: timestamp is in the future');
  }

  const hasExplicitReferral =
    params.referralAddress !== undefined ||
    params.referralBps !== undefined ||
    params.referralValue !== undefined ||
    (params.referral !== undefined && params.referral !== null);
  const envReferral = hasExplicitReferral ? undefined : resolveStonFiReferralConfig();
  const rawReferralAddress =
    params.referralAddress ?? params.referral?.address ?? envReferral?.address;
  const rawReferralBps =
    params.referralBps ??
    params.referralValue ??
    params.referral?.bps ??
    envReferral?.bps;

  let referralAddress: string | undefined;
  let referralValue: number | undefined;
  if (rawReferralAddress !== undefined) {
    const referral = parseBasechainAddress(rawReferralAddress, 'referralAddress');
    referralAddress = referral.toString({ bounceable: true, urlSafe: true });
  }
  if (rawReferralBps !== undefined) {
    if (
      typeof rawReferralBps !== 'number' ||
      !Number.isInteger(rawReferralBps) ||
      rawReferralBps < 1 ||
      rawReferralBps > MAX_STONFI_REFERRAL_BPS
    ) {
      throw new Error(
        `Invalid referralBps: expected an integer in 1..${MAX_STONFI_REFERRAL_BPS}`
      );
    }
    referralValue = rawReferralBps;
  }
  if (!referralAddress) referralValue = undefined;

  const routerType = await resolveRouterType(simulation);
  const contracts = dexFactory({
    majorVersion: routerMajorVersion,
    minorVersion: routerMinorVersion,
    ...(routerType ? { routerType } : {}),
  });

  const router = contracts.Router.create(routerAddress) as unknown as StonFiRouterLike;
  const proxyTon = contracts.pTON.create(ptonMasterAddress);
  const client = getStonFiSdkClient();
  const provider = client.provider(routerAddress);
  const userWalletAddress = userAddress.toString({ bounceable: true, urlSafe: true });
  const commonParams = {
    userWalletAddress,
    offerAmount: offerUnits,
    minAskAmount: minAskUnits,
    forwardGasAmount: forwardGas,
    ...(referralAddress ? { referralAddress } : {}),
    ...(referralAddress && referralValue !== undefined ? { referralValue } : {}),
  };

  let tx: SenderArguments;
  if (offer.isNative) {
    tx = await router.getSwapTonToJettonTxParams(provider, {
      ...commonParams,
      proxyTon,
      askJettonAddress: ask.address,
    });
  } else if (ask.isNative) {
    tx = await router.getSwapJettonToTonTxParams(provider, {
      ...commonParams,
      offerJettonAddress: offer.address,
      proxyTon,
    });
  } else {
    tx = await router.getSwapJettonToJettonTxParams(provider, {
      ...commonParams,
      offerJettonAddress: offer.address,
      askJettonAddress: ask.address,
    });
  }

  if (!tx || !tx.body || typeof tx.body === 'string') {
    throw new Error('STON.fi SDK did not return a swap message payload');
  }
  const targetAddress = parseBasechainAddress(tx.to.toString(), 'swap target address');
  if (targetAddress.workChain !== 0) {
    throw new Error('Swap target address must be on Basechain (wc=0)');
  }
  const amount = BigInt(tx.value);
  if (amount <= 0n) {
    throw new Error('STON.fi SDK returned a non-positive swap transaction value');
  }
  const maxAttachedNano = offer.isNative
    ? offerUnits + 1_800_000_000n
    : 1_500_000_000n;
  if (amount > maxAttachedNano) {
    throw new Error(
      `STON.fi SDK returned an unsafe swap transaction value ${amount} nanoTON (max ${maxAttachedNano})`
    );
  }
  const payloadCell: Cell = tx.body;
  const payload = payloadCell.toBoc().toString('base64');
  if (payload.length === 0) {
    throw new Error('STON.fi SDK returned an empty swap payload');
  }

  return {
    address: targetAddress.toString({ bounceable: true, urlSafe: true }),
    amount: amount.toString(),
    payload,
  };
}
