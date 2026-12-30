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

function isWhitespace(ch) {
  return (
    ch === ' ' ||
    ch === '\t' ||
    ch === '\n' ||
    ch === '\r' ||
    ch === '\f' ||
    ch === '\v'
  );
}

function skipTrivia(code, index) {
  let i = index;
  while (i < code.length) {
    const ch = code[i];
    if (isWhitespace(ch)) {
      i += 1;
      continue;
    }
    if (ch === '/' && code[i + 1] === '/') {
      i += 2;
      while (i < code.length && code[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      i = end === -1 ? code.length : end + 2;
      continue;
    }
    break;
  }
  return i;
}

function isIdentifierStart(ch) {
  return ch !== undefined && /[A-Za-z_$]/.test(ch);
}

function isIdentifierPart(ch) {
  return ch !== undefined && /[A-Za-z0-9_$]/.test(ch);
}

function readIdentifier(code, start) {
  let end = start + 1;
  while (end < code.length && isIdentifierPart(code[end])) end += 1;
  return { name: code.slice(start, end), end };
}

function readStringLiteral(code, start) {
  const quote = code[start];
  if (quote !== '"' && quote !== "'") return null;
  let value = '';
  let i = start + 1;
  while (i < code.length) {
    const ch = code[i];
    if (ch === '\\') {
      if (i + 1 >= code.length) return null;
      const esc = code[i + 1];
      if (esc === 'n') value += '\n';
      else if (esc === 'r') value += '\r';
      else if (esc === 't') value += '\t';
      else if (esc === 'u' && /^[0-9a-fA-F]{4}$/.test(code.slice(i + 2, i + 6))) {
        value += String.fromCharCode(parseInt(code.slice(i + 2, i + 6), 16));
        i += 6;
        continue;
      } else if (esc === 'x' && /^[0-9a-fA-F]{2}$/.test(code.slice(i + 2, i + 4))) {
        value += String.fromCharCode(parseInt(code.slice(i + 2, i + 4), 16));
        i += 4;
        continue;
      } else {
        value += esc;
      }
      i += 2;
      continue;
    }
    if (ch === quote) return { value, end: i + 1 };
    if (ch === '\n' || ch === '\r') return null;
    value += ch;
    i += 1;
  }
  return null;
}

function skipStringLiteral(code, start) {
  const quote = code[start];
  let i = start + 1;
  while (i < code.length) {
    if (code[i] === '\\') {
      i += 2;
      continue;
    }
    if (code[i] === quote) return i + 1;
    i += 1;
  }
  return code.length;
}

function skipTemplateLiteral(code, start) {
  let i = start + 1;
  while (i < code.length) {
    if (code[i] === '\\') {
      i += 2;
      continue;
    }
    if (code[i] === '`') return i + 1;
    i += 1;
  }
  return code.length;
}

function skipBalancedBraces(code, start) {
  let depth = 0;
  let i = start;
  while (i < code.length) {
    const ch = code[i];
    if (ch === '"' || ch === "'") {
      i = skipStringLiteral(code, i);
      continue;
    }
    if (ch === '`') {
      i = skipTemplateLiteral(code, i);
      continue;
    }
    if (ch === '/' && code[i + 1] === '/') {
      i += 2;
      while (i < code.length && code[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      i = end === -1 ? code.length : end + 2;
      continue;
    }
    if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
    i += 1;
  }
  return code.length;
}

function parseImportAt(code, afterImport) {
  const j = skipTrivia(code, afterImport);
  const first = code[j];
  if (first === undefined || first === '.') return null; // import.meta
  if (first === '(') {
    const argStart = skipTrivia(code, j + 1);
    const quote = code[argStart];
    if (quote === '"' || quote === "'") {
      const lit = readStringLiteral(code, argStart);
      if (lit) return { kind: 'dynamic', spec: lit.value, end: lit.end };
    }
    return null;
  }
  if (first === '"' || first === "'") {
    const lit = readStringLiteral(code, j);
    if (lit) return { kind: 'static', spec: lit.value, end: lit.end };
    return null;
  }
  // Static import with a default, namespace, or named binding clause. Support
  // minified forms such as `import{d as x}from"./chunk.js"` where whitespace
  // around braces and `from` is omitted.
  let k = j;
  let depth = 0;
  while (k < code.length) {
    const ch = code[k];
    if (isWhitespace(ch)) {
      k += 1;
      continue;
    }
    if (ch === '/' && code[k + 1] === '/') {
      k += 2;
      while (k < code.length && code[k] !== '\n') k += 1;
      continue;
    }
    if (ch === '/' && code[k + 1] === '*') {
      const end = code.indexOf('*/', k + 2);
      k = end === -1 ? code.length : end + 2;
      continue;
    }
    if (ch === '{') {
      depth += 1;
      k += 1;
      continue;
    }
    if (ch === '}') {
      if (depth === 0) return null;
      depth -= 1;
      k += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      if (depth === 0) return null;
      k = skipStringLiteral(code, k);
      continue;
    }
    if (depth === 0 && ch === '*') {
      k += 1;
      continue;
    }
    if (isIdentifierStart(ch)) {
      const id = readIdentifier(code, k);
      if (depth === 0 && id.name === 'from') {
        const litStart = skipTrivia(code, id.end);
        const quote = code[litStart];
        if (quote === '"' || quote === "'") {
          const lit = readStringLiteral(code, litStart);
          if (lit) return { kind: 'static', spec: lit.value, end: lit.end };
        }
      }
      k = id.end;
      continue;
    }
    if (ch === ',' || (depth > 0 && ch === ':')) {
      k += 1;
      continue;
    }
    return null;
  }
  return null;
}

function parseExportAt(code, afterExport) {
  const j = skipTrivia(code, afterExport);
  const first = code[j];
  if (first === '*') {
    let k = skipTrivia(code, j + 1);
    if (isIdentifierStart(code[k])) {
      const id = readIdentifier(code, k);
      if (id.name === 'as') {
        k = skipTrivia(code, id.end);
        if (isIdentifierStart(code[k])) {
          k = readIdentifier(code, k).end;
        } else if (code[k] === '"' || code[k] === "'") {
          const lit = readStringLiteral(code, k);
          if (!lit) return null;
          k = lit.end;
        } else {
          return null;
        }
        k = skipTrivia(code, k);
      }
    }
    if (!isIdentifierStart(code[k])) return null;
    const fromId = readIdentifier(code, k);
    if (fromId.name !== 'from') return null;
    const litStart = skipTrivia(code, fromId.end);
    const lit = readStringLiteral(code, litStart);
    if (!lit) return null;
    return { kind: 'static', spec: lit.value, end: lit.end };
  }
  if (first === '{') {
    const afterBraces = skipBalancedBraces(code, j);
    const fromStart = skipTrivia(code, afterBraces);
    if (!isIdentifierStart(code[fromStart])) return null;
    const fromId = readIdentifier(code, fromStart);
    if (fromId.name !== 'from') return null;
    const litStart = skipTrivia(code, fromId.end);
    const lit = readStringLiteral(code, litStart);
    if (!lit) return null;
    return { kind: 'static', spec: lit.value, end: lit.end };
  }
  return null;
}

function parseModuleEdges(code) {
  const edges = { static: [], dynamic: [] };
  let i = 0;
  let previousSignificant = '';
  while (i < code.length) {
    const ch = code[i];
    if (isWhitespace(ch)) {
      i += 1;
      continue;
    }
    if (ch === '/' && code[i + 1] === '/') {
      i += 2;
      while (i < code.length && code[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      i = end === -1 ? code.length : end + 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      i = skipStringLiteral(code, i);
      previousSignificant = 'string';
      continue;
    }
    if (ch === '`') {
      i = skipTemplateLiteral(code, i);
      previousSignificant = 'template';
      continue;
    }
    if (isIdentifierStart(ch)) {
      const id = readIdentifier(code, i);
      if (id.name === 'import' && previousSignificant !== '.') {
        const parsed = parseImportAt(code, id.end);
        if (parsed) {
          if (parsed.spec.startsWith('./') || parsed.spec.startsWith('../')) {
            if (parsed.kind === 'dynamic') edges.dynamic.push(parsed.spec);
            else edges.static.push(parsed.spec);
          }
          i = Math.max(parsed.end, id.end);
          previousSignificant = 'import';
          continue;
        }
      } else if (id.name === 'export' && previousSignificant !== '.') {
        const parsed = parseExportAt(code, id.end);
        if (parsed) {
          if (parsed.spec.startsWith('./') || parsed.spec.startsWith('../')) {
            edges.static.push(parsed.spec);
          }
          i = Math.max(parsed.end, id.end);
          previousSignificant = 'export';
          continue;
        }
      }
      i = id.end;
      previousSignificant = 'identifier';
      continue;
    }
    previousSignificant = ch;
    i += 1;
  }
  return edges;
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
    let edges = importCache.get(file);
    if (!edges) {
      const code = readFileSync(file, 'utf8');
      codeCache.set(file, code);
      const parsed = parseModuleEdges(code);
      edges = {
        static: parsed.static.map((spec) => resolveLocalModule(file, spec, distDir)),
        dynamic: parsed.dynamic.map((spec) => resolveLocalModule(file, spec, distDir)),
      };
      importCache.set(file, edges);
    }
    // Static imports evaluate before the importing module; dynamic imports run
    // after it. Both are traversed so dependency-order checks cannot miss
    // chunks reached through any import/re-export edge.
    for (const dep of edges.static) {
      visit(dep);
    }
    order.push(file);
    for (const dep of edges.dynamic) {
      visit(dep);
    }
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
    const shimEdges = importCache.get(shimFile) ?? { static: [], dynamic: [] };
    const shimImports = shimEdges.static;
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
