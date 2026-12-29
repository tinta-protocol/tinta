import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

const scriptPath = path.resolve(__dirname, '../scripts/check-tma-bundle-order.mjs');
const realDistDir = path.resolve(__dirname, '../dist/tma');

function runChecker(distDir: string, extraArgs: string[] = []) {
  return spawnSync(process.execPath, [scriptPath, '--dist', distDir, ...extraArgs], {
    encoding: 'utf8',
  });
}

function makeTempDist(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'tinta-bundle-smoke-'));
  mkdirSync(path.join(dir, 'assets'), { recursive: true });
  return dir;
}

describe('check-tma-bundle-order smoke gate', () => {
  const createdDirs: string[] = [];

  afterEach(() => {
    while (createdDirs.length > 0) {
      const dir = createdDirs.pop()!;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects the exact production bug where vendor-ton-core evaluates before bufferShim', () => {
    const dir = makeTempDist();
    createdDirs.push(dir);
    writeFileSync(
      path.join(dir, 'index.html'),
      '<!doctype html><html><head><script type="module" src="./assets/index-1.js"></script></head></html>'
    );
    writeFileSync(
      path.join(dir, 'app.html'),
      '<!doctype html><html><head><script type="module" src="./assets/app-1.js"></script></head></html>'
    );
    writeFileSync(
      path.join(dir, 'assets/index-1.js'),
      'import"./registryNotice-1.js";console.log("index");'
    );
    writeFileSync(
      path.join(dir, 'assets/app-1.js'),
      'import"./registryNotice-1.js";console.log("app");'
    );
    writeFileSync(
      path.join(dir, 'assets/registryNotice-1.js'),
      'import"./vendor-ton-core-1.js";globalThis.Buffer=Uint8Array;'
    );
    writeFileSync(
      path.join(dir, 'assets/vendor-ton-core-1.js'),
      'export const EMPTY=Buffer.alloc(0);'
    );

    const res = runChecker(dir, ['--skip-runtime']);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/no buffer-shim chunk/i);
  });

  it('rejects a buffer-shim chunk that declares any static import', () => {
    const dir = makeTempDist();
    createdDirs.push(dir);
    writeFileSync(
      path.join(dir, 'index.html'),
      '<!doctype html><html><head><script type="module" src="./assets/index-1.js"></script></head></html>'
    );
    writeFileSync(
      path.join(dir, 'app.html'),
      '<!doctype html><html><head><script type="module" src="./assets/app-1.js"></script></head></html>'
    );
    writeFileSync(path.join(dir, 'assets/index-1.js'), 'import"./vendor-ton-core-1.js";');
    writeFileSync(path.join(dir, 'assets/app-1.js'), 'import"./vendor-ton-core-1.js";');
    writeFileSync(
      path.join(dir, 'assets/vendor-ton-core-1.js'),
      'import"./buffer-shim-1.js";export const EMPTY=Buffer.alloc(0);'
    );
    writeFileSync(
      path.join(dir, 'assets/buffer-shim-1.js'),
      'import"./helper-1.js";globalThis.Buffer=class extends Uint8Array{static alloc(n){return new this(n);}};'
    );
    writeFileSync(path.join(dir, 'assets/helper-1.js'), 'export const x=1;');

    const res = runChecker(dir, ['--skip-runtime']);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/zero static imports/i);
  });

  it('passes a fixed synthetic dist and executes the real V8 no-Buffer import check', () => {
    const dir = makeTempDist();
    createdDirs.push(dir);
    writeFileSync(
      path.join(dir, 'index.html'),
      '<!doctype html><html><head><script type="module" src="./assets/index-1.js"></script></head></html>'
    );
    writeFileSync(
      path.join(dir, 'app.html'),
      '<!doctype html><html><head><script type="module" src="./assets/app-1.js"></script></head></html>'
    );
    writeFileSync(path.join(dir, 'assets/index-1.js'), 'import"./registryNotice-1.js";');
    writeFileSync(path.join(dir, 'assets/app-1.js'), 'import"./registryNotice-1.js";');
    writeFileSync(
      path.join(dir, 'assets/registryNotice-1.js'),
      'import"./vendor-ton-core-1.js";export const ok=true;'
    );
    writeFileSync(
      path.join(dir, 'assets/vendor-ton-core-1.js'),
      'import"./buffer-shim-1.js";export const EMPTY=Buffer.alloc(0);'
    );
    writeFileSync(
      path.join(dir, 'assets/buffer-shim-1.js'),
      'if(typeof globalThis.Buffer==="undefined"){class B extends Uint8Array{static alloc(n){return new B(n);}}globalThis.Buffer=B;}'
    );

    const res = runChecker(dir);
    expect(res.status).toBe(0);
    expect(res.stdout).toContain('V8 no-Buffer import passed');
  });

  it('passes against the real built services/dist/tma bundle when present', () => {
    if (!existsSync(path.join(realDistDir, 'index.html'))) {
      return;
    }
    const res = runChecker(realDistDir);
    expect(res.stderr).toBe('');
    expect(res.status).toBe(0);
    expect(res.stdout).toContain('V8 no-Buffer import passed');
  });
});
