/**
 * Minimal Jest transformer for the synced zero-dependency ES module loader
 * `src/tma/src/wasm/aegisWasm.mjs`.
 *
 * Jest runs the services test suite as CommonJS. This transformer compiles the
 * single-file ESM source down to CommonJS with TypeScript's own transpiler and
 * rewrites the one `import.meta.url` occurrence to a CJS equivalent so the real
 * `loadAegisWasm` can be exercised directly against `aegis_pq_wasm.wasm` in Jest.
 */
const ts = require('typescript');

module.exports = {
  process(sourceText, sourcePath) {
    const transpiled = ts.transpileModule(sourceText, {
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.CommonJS,
        esModuleInterop: true,
        allowJs: true,
      },
      fileName: sourcePath.replace(/\.mjs$/, '.ts'),
      reportDiagnostics: false,
    }).outputText;

    const code = transpiled.replace(
      /import\.meta\.url/g,
      "require('url').pathToFileURL(__filename).href"
    );

    return { code };
  },
};
