#!/usr/bin/env node
/**
 * Release artifact guard (API-L-05).
 *
 * Normal dev/CI builds stay green. When `AEGIS_RELEASE_CHECK=1` (or
 * `--release`) is set, fail if the built TMA `tonconnect-manifest.json` or
 * any built JS still contains placeholder markers (`[PLACEHOLDER`) or
 * `example.com` URLs. `--dist <dir>` overrides the default `services/dist/tma`
 * target (used by regression tests).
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
];

// Vendored `@tonconnect/ui` (emitted as `assets/lib-*.js`) contains a single
// internal URL-parser helper using `new URL("https://example.com")`. Strip
// only that exact vendored occurrence; any app-code or other example.com leak
// in lib chunks still fails the release gate.
const VENDORED_LIB_FILE = /^assets\/lib-[^/]+\.js$/i;
const VENDORED_LIB_EXAMPLE_ALLOWANCES = [
  /new\s+URL\(\s*(["'])https:\/\/example\.com\1\s*\)/g,
];

function findViolations(text, relativeFile = '') {
  let scannable = text;
  if (VENDORED_LIB_FILE.test(relativeFile)) {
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

function listJsFiles(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listJsFiles(full));
    } else if (entry.isFile() && /\.(?:m?js|cjs)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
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
  const manifestPath = path.join(distDir, 'tonconnect-manifest.json');
  if (!existsSync(manifestPath)) {
    violations.push(`missing tonconnect-manifest.json in ${distDir}`);
  } else {
    const raw = readFileSync(manifestPath, 'utf8');
    try {
      JSON.parse(raw);
    } catch {
      violations.push(`tonconnect-manifest.json is not valid JSON: ${manifestPath}`);
    }
    for (const label of findViolations(raw, 'tonconnect-manifest.json')) {
      violations.push(`tonconnect-manifest.json contains placeholder marker ${label}`);
    }
  }

  for (const file of listJsFiles(distDir)) {
    const raw = readFileSync(file, 'utf8');
    const relativeFile = path.relative(distDir, file).split(path.sep).join('/');
    for (const label of findViolations(raw, relativeFile)) {
      violations.push(
        `built JS ${relativeFile} contains placeholder marker ${label}`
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
