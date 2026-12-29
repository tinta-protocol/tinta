#!/usr/bin/env node
/**
 * TMA ES-module evaluation order + no-Buffer V8 runtime smoke gate.
 *
 * Prevents regressions where Rollup splits `@ton/core` (which evaluates
 * `Buffer.alloc(0)` at top-level) into a chunk that runs before `bufferShim`.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const servicesRoot = path.resolve(scriptDir, '..');

function parseArgs(argv) {
  let distDir = path.join(servicesRoot, 'dist', 'tma');
  let skipRuntime = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dist' && i + 1 < argv.length) {
      distDir = path.resolve(argv[++i]);
    } else if (arg.startsWith('--dist=')) {
      distDir = path.resolve(arg.slice('--dist='.length));
    } else if (arg === '--skip-runtime') {
      skipRuntime = true;
    }
  }
  return { distDir, skipRuntime };
}

function extractEntryScripts(html) {
  const entries = [];
  const scriptTagRe = /<script\b[^>]*>/gi;
  for (const match of html.matchAll(scriptTagRe)) {
    const tag = match[0];
    if (!/\btype\s*=\s*(?:"module"|'module'|module\b)/i.test(tag)) continue;
    const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(tag);
    if (!srcMatch) continue;
    const src = srcMatch[1] ?? srcMatch[2] ?? srcMatch[3];
    if (src && !/^https?:\/\//i.test(src) && !src.startsWith('//')) {
      entries.push(src);
    }
  }
  return entries;
}

function stripCommentsAndDynamicImports(code) {
  // Remove block/line comments only where safe enough for import-specifier scanning.
  // Keep string literals intact by scanning sequentially.
  let out = '';
  let i = 0;
  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let j = i + 1;
      while (j < code.length) {
        if (code[j] === '\\') {
          j += 2;
          continue;
        }
        if (code[j] === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      out += code.slice(i, j);
      i = j;
      continue;
    }
    if (ch === '`') {
      let j = i + 1;
      while (j < code.length) {
        if (code[j] === '\\') {
          j += 2;
          continue;
        }
        if (code[j] === '`') {
          j += 1;
          break;
        }
        j += 1;
      }
      out += '``';
      i = j;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < code.length && code[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = code.indexOf('*/', i + 2);
      i = end === -1 ? code.length : end + 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function parseStaticImports(code) {
  const cleaned = stripCommentsAndDynamicImports(code);
  const specifiers = [];
  const staticImportRe =
    /(?:^|[;\n\r}])\s*import\s*(?:[\s\S]*?\sfrom\s*)?(["'])([^"']+)\1/g;
  for (const match of cleaned.matchAll(staticImportRe)) {
    const spec = match[2];
    if (spec.startsWith('./') || spec.startsWith('../')) {
      specifiers.push(spec);
    }
  }
  return specifiers;
}

function resolveLocalModule(fromFile, spec, distDir) {
  const resolved = path.resolve(path.dirname(fromFile), spec);
  const rel = path.relative(distDir, resolved);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`import escapes distDir: ${spec} from ${fromFile}`);
  }
  if (!existsSync(resolved)) {
    throw new Error(`missing imported module: ${spec} (resolved ${resolved}) from ${fromFile}`);
  }
  return resolved;
}

function isBufferShimFile(absPath, distDir) {
  const rel = path.relative(distDir, absPath).split(path.sep).join('/');
  return /^assets\/buffer-shim(?:-[^/]+)?\.js$/i.test(rel);
}

function isVendorTonCoreFile(absPath, distDir) {
  const rel = path.relative(distDir, absPath).split(path.sep).join('/');
  return /^assets\/vendor-ton-core(?:-[^/]+)?\.js$/i.test(rel);
}

function evalOrderFromEntry(entryFile, distDir, codeCache, importCache) {
  const visited = new Set();
  const order = [];
  function visit(file) {
    if (visited.has(file)) return;
    visited.add(file);
    let imports = importCache.get(file);
    if (!imports) {
      const code = readFileSync(file, 'utf8');
      codeCache.set(file, code);
      imports = parseStaticImports(code).map((spec) =>
        resolveLocalModule(file, spec, distDir)
      );
      importCache.set(file, imports);
    }
    for (const dep of imports) {
      visit(dep);
    }
    order.push(file);
  }
  visit(entryFile);
  return order;
}

function fail(errors) {
  console.error('[check-tma-bundle-order] FAILED:');
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

const { distDir, skipRuntime } = parseArgs(process.argv.slice(2));
const errors = [];

if (!existsSync(distDir) || !statSync(distDir).isDirectory()) {
  fail([`dist directory missing: ${distDir}`]);
}

const codeCache = new Map();
const importCache = new Map();
const htmlPages = ['index.html', 'app.html'];
let shimFileFound = null;
let vendorTonCoreFile = null;

for (const page of htmlPages) {
  const pagePath = path.join(distDir, page);
  if (!existsSync(pagePath)) {
    errors.push(`missing HTML entry: ${page}`);
    continue;
  }
  const html = readFileSync(pagePath, 'utf8');
  const entries = extractEntryScripts(html);
  if (entries.length === 0) {
    errors.push(`${page}: no local <script type="module" src="..."> entrypoint found`);
    continue;
  }
  for (const entrySrc of entries) {
    const cleanSrc = entrySrc.replace(/^\.\//, '').split(/[?#]/)[0];
    const entryFile = path.resolve(distDir, cleanSrc);
    if (!existsSync(entryFile)) {
      errors.push(`${page}: entrypoint missing on disk: ${entrySrc}`);
      continue;
    }
    const order = evalOrderFromEntry(entryFile, distDir, codeCache, importCache);
    const shimIdx = order.findIndex((f) => isBufferShimFile(f, distDir));
    if (shimIdx === -1) {
      errors.push(`${page}: no buffer-shim chunk in static evaluation graph of ${entrySrc}`);
      continue;
    }
    const shimFile = order[shimIdx];
    shimFileFound = shimFile;
    const shimImports = importCache.get(shimFile) ?? [];
    if (shimImports.length > 0) {
      const relImports = shimImports.map((f) =>
        path.relative(distDir, f).split(path.sep).join('/')
      );
      errors.push(
        `${page}: buffer-shim chunk must have zero static imports, found: ${relImports.join(', ')}`
      );
    }
    for (let idx = 0; idx < order.length; idx += 1) {
      const file = order[idx];
      if (file === shimFile) continue;
      const rel = path.relative(distDir, file).split(path.sep).join('/');
      const code = codeCache.get(file) ?? '';
      const isTonCore = isVendorTonCoreFile(file, distDir);
      if (isTonCore) vendorTonCoreFile = file;
      const referencesBuffer = isTonCore || /\bBuffer\b/.test(code);
      if (referencesBuffer && idx < shimIdx) {
        errors.push(
          `${page}: chunk ${rel} evaluates at index ${idx} BEFORE buffer-shim (index ${shimIdx})`
        );
      }
    }
  }
}

if (errors.length > 0) {
  fail(errors);
}

if (!skipRuntime) {
  if (!vendorTonCoreFile) {
    fail(['no vendor-ton-core chunk found for runtime no-Buffer V8 check']);
  }
  const moduleUrl = pathToFileURL(vendorTonCoreFile).href;
  const runtimeScript = `
delete globalThis.Buffer;
if (typeof globalThis.Buffer !== 'undefined') {
  throw new Error('failed to delete globalThis.Buffer');
}
await import(${JSON.stringify(moduleUrl)});
if (typeof globalThis.Buffer !== 'function') {
  throw new Error('globalThis.Buffer was not installed after importing vendor-ton-core');
}
if (globalThis.Buffer.alloc(0).length !== 0) {
  throw new Error('globalThis.Buffer.alloc(0) returned invalid length');
}
`;
  try {
    execFileSync(process.execPath, ['--input-type=module', '-e', runtimeScript], {
      stdio: 'pipe',
      encoding: 'utf8',
    });
  } catch (err) {
    const stderr = err && typeof err === 'object' && 'stderr' in err ? String(err.stderr) : String(err);
    fail([`V8 no-Buffer import check failed for ${path.relative(distDir, vendorTonCoreFile)}: ${stderr.trim()}`]);
  }
}

const shimRel = shimFileFound
  ? path.relative(distDir, shimFileFound).split(path.sep).join('/')
  : 'none';
const coreRel = vendorTonCoreFile
  ? path.relative(distDir, vendorTonCoreFile).split(path.sep).join('/')
  : 'none';
console.log(
  `[check-tma-bundle-order] OK: ${shimRel} evaluates first (before ${coreRel})${skipRuntime ? '' : '; V8 no-Buffer import passed'}`
);
