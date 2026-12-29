#!/usr/bin/env node
/**
 * Release artifact guard (API-L-05).
 *
 * Normal dev/CI builds stay green. When `AEGIS_RELEASE_CHECK=1` (or
 * `--release`) is set, fail if any built text artifact under `dist/tma`
 * contains placeholder markers (`[PLACEHOLDER`, `example.com`,
 * `REPLACE_WITH_`) or if `tonconnect-manifest.json` is missing, malformed, or
 * declares a non-HTTPS, loopback, or example.com URL. The vendored
 * `assets/lib-*.js` chunk gets one narrow `new URL("https://example.com")`
 * allowance; every other file type (HTML, CSS, JSON, XML, TXT, SVG, maps) is
 * scanned without allowances. `--dist <dir>` overrides the default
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
const MANIFEST_URL_FIELDS = ['url', 'iconUrl', 'termsOfUseUrl', 'privacyPolicyUrl'];
const REQUIRED_MANIFEST_URL_FIELDS = new Set(['url']);
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '0.0.0.0']);

function isVendoredJsFile(relativeFile) {
  return /\.js$/i.test(relativeFile) && VENDORED_LIB_FILE.test(relativeFile);
}

function findViolations(text, relativeFile = '') {
  let scannable = text;
  if (isVendoredJsFile(relativeFile)) {
    for (const allowance of VENDORED_LIB_EXAMPLE_ALLOWANCES) {
      scannable = scannable.replace(allowance, '');
    }
  }
  const found = [];
  for (const pattern of PLACEHOLDER_PATTERNS) {
    if (pattern.regex.test(scannable)) found.push(pattern.label);
  }
  return found;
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
  if (LOOPBACK_HOSTS.has(host) || host.endsWith('.localhost')) {
    problems.push(`tonconnect-manifest.json "${field}" must not use loopback host: ${raw}`);
  }
  if (host === 'example.com' || host.endsWith('.example.com')) {
    problems.push(`tonconnect-manifest.json "${field}" must not use example.com host: ${raw}`);
  }
  return problems;
}

function validateManifest(raw, manifestPath, violations) {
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
  for (const field of MANIFEST_URL_FIELDS) {
    const present =
      Object.prototype.hasOwnProperty.call(manifest, field) &&
      manifest[field] !== undefined &&
      manifest[field] !== null;
    if (!present) {
      if (REQUIRED_MANIFEST_URL_FIELDS.has(field)) {
        violations.push(`tonconnect-manifest.json is missing required "${field}" URL`);
      }
      continue;
    }
    violations.push(...validateManifestUrl(field, manifest[field]));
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
    validateManifest(raw, manifestPath, violations);
    for (const label of findViolations(raw, MANIFEST_FILE)) {
      violations.push(`tonconnect-manifest.json contains placeholder marker ${label}`);
    }
  }

  for (const file of listTextFiles(distDir)) {
    const relativeFile = path.relative(distDir, file).split(path.sep).join('/');
    if (relativeFile === MANIFEST_FILE) continue;
    const raw = readFileSync(file, 'utf8');
    for (const label of findViolations(raw, relativeFile)) {
      violations.push(
        `built artifact ${relativeFile} contains placeholder marker ${label}`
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
