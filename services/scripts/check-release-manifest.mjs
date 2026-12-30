#!/usr/bin/env node
/**
 * Release artifact guard (API-L-05).
 *
 * Normal dev/CI builds stay green. When `AEGIS_RELEASE_CHECK=1` (or
 * `--release`) is set, fail if any built text artifact under `dist/tma`
 * contains placeholder markers (`[PLACEHOLDER`, `example.com`,
 * `REPLACE_WITH_`), a loopback/wildcard URL, or if `tonconnect-manifest.json`
 * is missing, malformed, omits any required field (`url`, `name`, `iconUrl`,
 * `termsOfUseUrl`, `privacyPolicyUrl`), declares a non-HTTPS, loopback/wildcard,
 * or example.com URL, or references a missing same-origin public file from
 * `iconUrl` / `termsOfUseUrl` / `privacyPolicyUrl`. The vendored `assets/lib-*.js` chunk gets one narrow
 * `new URL("https://example.com")` allowance, and three chunk-scoped,
 * context-exact, single-occurrence JS allowances cover pre-existing local-only
 * fallback literals; every other file type (HTML, CSS, JSON, XML, TXT, SVG,
 * maps) is scanned without allowances. `--dist <dir>` overrides the default
 * `services/dist/tma` target (used by regression tests).
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const servicesRoot = path.resolve(scriptDir, '..');

function parseDistArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dist' && i + 1 < argv.length) return argv[i + 1];
    if (arg.startsWith('--dist=')) return arg.slice('--dist='.length);
  }
  return null;
}

const argv = process.argv.slice(2);
const releaseMode =
  process.env.AEGIS_RELEASE_CHECK === '1' || argv.includes('--release');
const distDir =
  parseDistArg(argv) ||
  process.env.AEGIS_RELEASE_DIST_DIR ||
  path.join(servicesRoot, 'dist', 'tma');

const PLACEHOLDER_PATTERNS = [
  { label: '[PLACEHOLDER', regex: /\[PLACEHOLDER/i },
  { label: 'example.com', regex: /example\.com/i },
  { label: 'REPLACE_WITH_', regex: /REPLACE_WITH_/i },
];

// Vendored `@tonconnect/ui` (emitted as `assets/lib-*.js`) contains a single
// internal URL-parser helper using `new URL("https://example.com")`. Strip
// only that exact vendored occurrence from JS lib chunks; any app-code or
// other example.com leak in lib chunks still fails the release gate. This
// allowance is strictly limited to JS files and NEVER applies to HTML, CSS,
// JSON, XML, TXT, SVG, or map artifacts.
const VENDORED_LIB_FILE = /^assets\/lib-[^/]+\.js$/i;
const VENDORED_LIB_EXAMPLE_ALLOWANCES = [
  /new\s+URL\(\s*(["'])https:\/\/example\.com\1\s*\)/g,
];

// Intentional local-only fallback literals already shipped by the TMA bundle
// (browser base URI fallback, local indexer default, and axios's SSR fallback).
// Each allowance is tied to its exact emitting chunk path and exact surrounding
// code context, and its pattern is intentionally non-global so at most one
// occurrence per allowed chunk is stripped. Any other chunk, non-JS artifact,
// different context, or duplicate occurrence is still rejected.
const KNOWN_BUNDLED_LOCAL_URL_ALLOWANCES = [
  {
    file: /^assets\/index-[^/]+\.js$/i,
    pattern:
      /document\.baseURI\s*\?\s*document\.baseURI\s*:\s*(["'])https:\/\/localhost\/\1/,
  },
  {
    file: /^assets\/registryNotice-[^/]+\.js$/i,
    pattern:
      /\bconst\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*(["'])http:\/\/127\.0\.0\.1:8080\1/,
  },
  {
    file: /^assets\/vendor-ton-api-[^/]+\.js$/i,
    pattern: /window\.location\.href\s*\|\|\s*(["'])http:\/\/localhost\1/,
  },
];

function applyKnownBundledLocalUrlAllowances(text, relativeFile) {
  if (!/\.(?:js|mjs|cjs)$/i.test(relativeFile)) return text;
  let scannable = text;
  for (const allowance of KNOWN_BUNDLED_LOCAL_URL_ALLOWANCES) {
    if (!allowance.file.test(relativeFile)) continue;
    // Non-global replace: strips at most one exact occurrence per chunk.
    scannable = scannable.replace(allowance.pattern, '');
  }
  return scannable;
}

const TEXT_FILE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.html',
  '.htm',
  '.json',
  '.xml',
  '.txt',
  '.css',
  '.svg',
  '.map',
  '.webmanifest',
]);

const MANIFEST_FILE = 'tonconnect-manifest.json';
const MANIFEST_REQUIRED_FIELDS = ['url', 'name', 'iconUrl', 'termsOfUseUrl', 'privacyPolicyUrl'];
const MANIFEST_SAME_ORIGIN_FILE_FIELDS = ['iconUrl', 'termsOfUseUrl', 'privacyPolicyUrl'];
const URL_WITH_AUTHORITY_PATTERN =
  /\b([a-z][a-z0-9+.-]*):\\?\/\\?\/(\[[^\]]+\]|[^\s/?#"'`<>()\[\]{},;\\]+)/gi;

function isVendoredJsFile(relativeFile) {
  return /\.js$/i.test(relativeFile) && VENDORED_LIB_FILE.test(relativeFile);
}

function parseIpv4(host) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return null;
  const octets = match.slice(1).map(Number);
  return octets.every((octet) => octet >= 0 && octet <= 255) ? octets : null;
}

function parseIpv6(host) {
  let normalized = host.toLowerCase();
  const zoneIndex = normalized.indexOf('%');
  if (zoneIndex !== -1) normalized = normalized.slice(0, zoneIndex);
  if (!normalized.includes(':')) return null;
  if (normalized.includes('.')) {
    const lastColon = normalized.lastIndexOf(':');
    if (lastColon === -1) return null;
    const ipv4 = parseIpv4(normalized.slice(lastColon + 1));
    if (!ipv4) return null;
    const high = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const low = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${high}:${low}`;
  }
  const halves = normalized.split('::');
  if (halves.length > 2) return null;
  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = normalized.split(':');
    if (groups.length !== 8) return null;
  }
  const values = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    values.push(parseInt(group, 16));
  }
  return values;
}

function isDisallowedIpv4(octets) {
  const [first, second, third, fourth] = octets;
  return first === 127 || (first === 0 && second === 0 && third === 0 && fourth === 0);
}

function ipv6GroupsToIpv4(high, low) {
  return [high >> 8, high & 0xff, low >> 8, low & 0xff];
}

function isDisallowedIpv6(groups) {
  if (groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1) {
    return true;
  }
  if (groups.every((group) => group === 0)) return true;
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    return isDisallowedIpv4(ipv6GroupsToIpv4(groups[6], groups[7]));
  }
  if (groups.slice(0, 6).every((group) => group === 0)) {
    return isDisallowedIpv4(ipv6GroupsToIpv4(groups[6], groups[7]));
  }
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0xffff &&
    groups[5] === 0
  ) {
    return isDisallowedIpv4(ipv6GroupsToIpv4(groups[6], groups[7]));
  }
  return false;
}

function isLoopbackOrWildcardHost(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) return false;
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  const ipv4 = parseIpv4(host);
  if (ipv4) return isDisallowedIpv4(ipv4);
  if (host.includes(':')) {
    const ipv6 = parseIpv6(host);
    if (ipv6) return isDisallowedIpv6(ipv6);
  }
  return false;
}

function extractHostFromAuthority(authority) {
  const at = authority.lastIndexOf('@');
  let hostPort = at === -1 ? authority : authority.slice(at + 1);
  if (hostPort.startsWith('[')) {
    const end = hostPort.indexOf(']');
    return end === -1 ? null : hostPort.slice(0, end + 1);
  }
  const colon = hostPort.indexOf(':');
  if (colon !== -1) hostPort = hostPort.slice(0, colon);
  return hostPort || null;
}

function findLoopbackUrlHosts(text) {
  const hosts = [];
  const seen = new Set();
  for (const match of text.matchAll(URL_WITH_AUTHORITY_PATTERN)) {
    const scheme = match[1];
    const authority = match[2];
    const rawHost = extractHostFromAuthority(authority);
    if (!rawHost) continue;
    let host = rawHost;
    try {
      host = new URL(`${scheme}://${authority}`).hostname;
    } catch {
      // Fall back to the raw extracted host when the surrounding token is not a
      // complete URL (for example, malformed port punctuation in minified text).
    }
    if (isLoopbackOrWildcardHost(host)) {
      const normalized = normalizeHostname(host);
      if (!seen.has(normalized)) {
        seen.add(normalized);
        hosts.push(normalized);
      }
    }
  }
  return hosts;
}

function findViolations(text, relativeFile = '') {
  let scannable = text;
  if (isVendoredJsFile(relativeFile)) {
    for (const allowance of VENDORED_LIB_EXAMPLE_ALLOWANCES) {
      scannable = scannable.replace(allowance, '');
    }
  }
  scannable = applyKnownBundledLocalUrlAllowances(scannable, relativeFile);
  const placeholders = [];
  for (const pattern of PLACEHOLDER_PATTERNS) {
    if (pattern.regex.test(scannable)) placeholders.push(pattern.label);
  }
  return { placeholders, loopbackUrls: findLoopbackUrlHosts(scannable) };
}

function listTextFiles(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listTextFiles(full));
    } else if (
      entry.isFile() &&
      TEXT_FILE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())
    ) {
      out.push(full);
    }
  }
  return out;
}

function normalizeHostname(hostname) {
  let host = String(hostname || '').toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  return host.replace(/\.$/, '');
}

function validateManifestUrl(field, value) {
  const problems = [];
  if (typeof value !== 'string' || value.trim() === '') {
    return [`tonconnect-manifest.json "${field}" must be a non-empty https:// URL string`];
  }
  const raw = value.trim();
  if (/REPLACE_WITH_/i.test(raw)) {
    problems.push(`tonconnect-manifest.json "${field}" still contains REPLACE_WITH_`);
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    problems.push(`tonconnect-manifest.json "${field}" is not a valid URL: ${raw}`);
    return problems;
  }
  if (parsed.protocol !== 'https:') {
    problems.push(`tonconnect-manifest.json "${field}" must use https://: ${raw}`);
  }
  const host = normalizeHostname(parsed.hostname);
  if (isLoopbackOrWildcardHost(host)) {
    problems.push(
      `tonconnect-manifest.json "${field}" must not use loopback or wildcard host: ${raw}`
    );
  }
  if (host === 'example.com' || host.endsWith('.example.com')) {
    problems.push(`tonconnect-manifest.json "${field}" must not use example.com host: ${raw}`);
  }
  return problems;
}

function validateManifestName(value, violations) {
  if (typeof value !== 'string' || value.trim() === '') {
    violations.push('tonconnect-manifest.json "name" must be a non-empty string');
    return;
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    violations.push('tonconnect-manifest.json "name" contains control characters');
  }
}

function validateManifestReferencedFile(
  field,
  parsedUrl,
  manifestOrigin,
  distDir,
  violations
) {
  if (!manifestOrigin || parsedUrl.origin !== manifestOrigin) return;
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(parsedUrl.pathname);
  } catch {
    violations.push(
      `tonconnect-manifest.json "${field}" has an invalid URL-encoded path: ${parsedUrl.pathname}`
    );
    return;
  }
  const relativePath = decodedPath.replace(/^\/+/, '');
  const effectiveRelative =
    relativePath === '' || relativePath.endsWith('/')
      ? `${relativePath}index.html`
      : relativePath;
  const candidate = path.resolve(distDir, effectiveRelative);
  const rel = path.relative(distDir, candidate);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    violations.push(
      `tonconnect-manifest.json "${field}" references a path outside dist: ${parsedUrl.pathname}`
    );
    return;
  }
  let isFile = false;
  try {
    isFile = existsSync(candidate) && statSync(candidate).isFile();
  } catch {
    isFile = false;
  }
  if (!isFile) {
    violations.push(
      `tonconnect-manifest.json "${field}" references missing same-origin public file "${parsedUrl.pathname}" (expected ${effectiveRelative} in dist)`
    );
  }
}

function validateManifest(raw, manifestPath, violations, distDir) {
  let manifest;
  try {
    manifest = JSON.parse(raw);
  } catch {
    violations.push(`tonconnect-manifest.json is not valid JSON: ${manifestPath}`);
    return;
  }
  if (manifest === null || typeof manifest !== 'object' || Array.isArray(manifest)) {
    violations.push(`tonconnect-manifest.json must be a JSON object: ${manifestPath}`);
    return;
  }
  for (const field of MANIFEST_REQUIRED_FIELDS) {
    const present =
      Object.prototype.hasOwnProperty.call(manifest, field) &&
      manifest[field] !== undefined &&
      manifest[field] !== null;
    if (!present) {
      if (field === 'name') {
        violations.push('tonconnect-manifest.json is missing required "name"');
      } else {
        violations.push(`tonconnect-manifest.json is missing required "${field}" URL`);
      }
      continue;
    }
    if (field === 'name') {
      validateManifestName(manifest[field], violations);
      continue;
    }
    violations.push(...validateManifestUrl(field, manifest[field]));
  }

  let manifestOrigin = null;
  if (typeof manifest.url === 'string' && manifest.url.trim() !== '') {
    try {
      const parsedUrl = new URL(manifest.url.trim());
      if (parsedUrl.protocol === 'https:') manifestOrigin = parsedUrl.origin;
    } catch {
      // validateManifestUrl already reported the malformed URL.
    }
  }
  for (const field of MANIFEST_SAME_ORIGIN_FILE_FIELDS) {
    const value = manifest[field];
    if (typeof value !== 'string' || value.trim() === '') continue;
    let parsedUrl;
    try {
      parsedUrl = new URL(value.trim());
    } catch {
      continue; // validateManifestUrl already reported the malformed URL.
    }
    if (parsedUrl.protocol !== 'https:') continue;
    validateManifestReferencedFile(field, parsedUrl, manifestOrigin, distDir, violations);
  }
}

if (!releaseMode) {
  console.log(
    '[check-release-manifest] skipped (set AEGIS_RELEASE_CHECK=1 or pass --release)'
  );
  process.exit(0);
}

const violations = [];

if (!existsSync(distDir) || !statSync(distDir).isDirectory()) {
  violations.push(`dist directory is missing: ${distDir}`);
} else {
  const manifestPath = path.join(distDir, MANIFEST_FILE);
  if (!existsSync(manifestPath)) {
    violations.push(`missing tonconnect-manifest.json in ${distDir}`);
  } else {
    const raw = readFileSync(manifestPath, 'utf8');
    validateManifest(raw, manifestPath, violations, distDir);
    const manifestScan = findViolations(raw, MANIFEST_FILE);
    for (const label of manifestScan.placeholders) {
      violations.push(`tonconnect-manifest.json contains placeholder marker ${label}`);
    }
    for (const host of manifestScan.loopbackUrls) {
      violations.push(
        `tonconnect-manifest.json contains loopback/wildcard URL host: ${host}`
      );
    }
  }

  for (const file of listTextFiles(distDir)) {
    const relativeFile = path.relative(distDir, file).split(path.sep).join('/');
    if (relativeFile === MANIFEST_FILE) continue;
    const raw = readFileSync(file, 'utf8');
    const artifactScan = findViolations(raw, relativeFile);
    for (const label of artifactScan.placeholders) {
      violations.push(
        `built artifact ${relativeFile} contains placeholder marker ${label}`
      );
    }
    for (const host of artifactScan.loopbackUrls) {
      violations.push(
        `built artifact ${relativeFile} contains loopback/wildcard URL host: ${host}`
      );
    }
  }
}

if (violations.length > 0) {
  console.error(
    '[check-release-manifest] release build contains placeholder values:'
  );
  for (const violation of violations) {
    console.error(`  - ${violation}`);
  }
  process.exit(1);
}

console.log(
  `[check-release-manifest] release artifacts clean: ${path.relative(process.cwd(), distDir) || distDir}`
);
