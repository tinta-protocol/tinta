import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

const bundleOrderScript = path.resolve(
  __dirname,
  '../scripts/check-tma-bundle-order.mjs'
);
const releaseManifestScript = path.resolve(
  __dirname,
  '../scripts/check-release-manifest.mjs'
);

const createdDirs: string[] = [];

function makeTempDist(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  createdDirs.push(dir);
  mkdirSync(path.join(dir, 'assets'), { recursive: true });
  return dir;
}

afterEach(() => {
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function runBundleOrderChecker(dir: string) {
  return spawnSync(
    process.execPath,
    [bundleOrderScript, '--dist', dir, '--skip-runtime'],
    { encoding: 'utf8' }
  );
}

function writeBundleGraph(
  dir: string,
  options: { indexEntry: string; appEntry?: string }
): void {
  writeFileSync(
    path.join(dir, 'index.html'),
    '<!doctype html><html><head><script type="module" src="./assets/index-1.js"></script></head></html>'
  );
  writeFileSync(
    path.join(dir, 'app.html'),
    '<!doctype html><html><head><script type="module" src="./assets/app-1.js"></script></head></html>'
  );
  writeFileSync(path.join(dir, 'assets/index-1.js'), options.indexEntry);
  writeFileSync(
    path.join(dir, 'assets/app-1.js'),
    options.appEntry ??
      'import"./buffer-shim.js";import{EMPTY as x}from"./vendor-ton-core.js";console.log(x);'
  );
  writeFileSync(
    path.join(dir, 'assets/buffer-shim.js'),
    'if(typeof globalThis.Buffer==="undefined"){class B extends Uint8Array{static alloc(n){return new B(n);}}globalThis.Buffer=B;}'
  );
  writeFileSync(
    path.join(dir, 'assets/vendor-ton-core.js'),
    'export const EMPTY=Buffer.alloc(0);'
  );
}

describe('check-tma-bundle-order module edge parsing', () => {
  it('rejects a minified named import of vendor-ton-core before buffer-shim', () => {
    const dir = makeTempDist('tinta-bundle-import-');
    writeBundleGraph(dir, {
      indexEntry:
        'import{d as x}from"./vendor-ton-core.js";import"./buffer-shim.js";console.log(x);',
    });

    const res = runBundleOrderChecker(dir);
    expect(res.status).toBe(1);
    expect(res.stderr).toMatch(
      /vendor-ton-core\.js evaluates at index \d+ BEFORE buffer-shim/
    );
  });

  it('rejects minified named re-export edges that evaluate vendor-ton-core before buffer-shim', () => {
    const dir = makeTempDist('tinta-bundle-reexport-named-');
    writeBundleGraph(dir, {
      indexEntry:
        'export{EMPTY as alias}from"./vendor-ton-core.js";import"./buffer-shim.js";',
    });

    const res = runBundleOrderChecker(dir);
    expect(res.status).toBe(1);
    expect(res.stderr).toMatch(
      /vendor-ton-core\.js evaluates at index \d+ BEFORE buffer-shim/
    );
  });

  it('rejects minified star re-export edges that evaluate vendor-ton-core before buffer-shim', () => {
    const dir = makeTempDist('tinta-bundle-reexport-star-');
    writeBundleGraph(dir, {
      indexEntry:
        'export*from"./vendor-ton-core.js";import"./buffer-shim.js";',
    });

    const res = runBundleOrderChecker(dir);
    expect(res.status).toBe(1);
    expect(res.stderr).toMatch(
      /vendor-ton-core\.js evaluates at index \d+ BEFORE buffer-shim/
    );
  });

  it('passes a valid buffer-shim-first module graph', () => {
    const dir = makeTempDist('tinta-bundle-valid-');
    writeBundleGraph(dir, {
      indexEntry:
        'import"./buffer-shim.js";import{EMPTY as x}from"./vendor-ton-core.js";console.log(x);',
    });

    const res = runBundleOrderChecker(dir);
    expect(res.stderr).toBe('');
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(
      /assets\/buffer-shim\.js evaluates first \(before assets\/vendor-ton-core\.js\)/
    );
  });
});

const VALID_MANIFEST = {
  url: 'https://tinta.inf-dev.org',
  name: 'Tinta Protocol',
  iconUrl: 'https://tinta.inf-dev.org/icon.png',
  termsOfUseUrl: 'https://tinta.inf-dev.org/terms-of-use.html',
  privacyPolicyUrl: 'https://tinta.inf-dev.org/privacy-policy.html',
};

function writeReleaseDist(
  dir: string,
  manifest: Record<string, string> = VALID_MANIFEST
): void {
  writeFileSync(
    path.join(dir, 'tonconnect-manifest.json'),
    JSON.stringify(manifest)
  );
  writeFileSync(
    path.join(dir, 'icon.png'),
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  );
  writeFileSync(
    path.join(dir, 'terms-of-use.html'),
    '<!doctype html><html lang="en"><head><title>Terms of Use — Tinta Protocol</title></head><body>Terms of Use</body></html>'
  );
  writeFileSync(
    path.join(dir, 'privacy-policy.html'),
    '<!doctype html><html lang="en"><head><title>Privacy Policy — Tinta Protocol</title></head><body>Privacy Policy</body></html>'
  );
}

function runReleaseManifestChecker(dir: string) {
  return spawnSync(
    process.execPath,
    [releaseManifestScript, '--dist', dir, '--release'],
    { encoding: 'utf8' }
  );
}

describe('check-release-manifest required fields and referenced files', () => {
  it('rejects a manifest missing any required field', () => {
    for (const field of [
      'name',
      'termsOfUseUrl',
      'privacyPolicyUrl',
      'iconUrl',
    ] as const) {
      const dir = makeTempDist('tinta-release-field-');
      const manifest: Record<string, string> = { ...VALID_MANIFEST };
      delete manifest[field];
      writeReleaseDist(dir, manifest);

      const res = runReleaseManifestChecker(dir);
      expect({ field, status: res.status }).toEqual({ field, status: 1 });
      expect(res.stderr).toContain(`missing required "${field}"`);
    }
  });

  it('rejects missing same-origin public files referenced by the manifest', () => {
    const cases = [
      { field: 'iconUrl', file: 'icon.png' },
      { field: 'termsOfUseUrl', file: 'terms-of-use.html' },
      { field: 'privacyPolicyUrl', file: 'privacy-policy.html' },
    ] as const;

    for (const { field, file } of cases) {
      const dir = makeTempDist('tinta-release-missing-file-');
      writeReleaseDist(dir);
      rmSync(path.join(dir, file));

      const res = runReleaseManifestChecker(dir);
      expect({ field, status: res.status }).toEqual({ field, status: 1 });
      expect(res.stderr).toContain(
        `tonconnect-manifest.json "${field}" references missing same-origin public file "/${file}"`
      );
    }
  });

  it('passes a complete valid manifest with existing referenced files', () => {
    const dir = makeTempDist('tinta-release-valid-');
    writeReleaseDist(dir);

    const res = runReleaseManifestChecker(dir);
    expect(res.stderr).toBe('');
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(/release artifacts clean/i);
  });
});
