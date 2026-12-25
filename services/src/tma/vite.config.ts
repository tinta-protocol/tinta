import { defineConfig, loadEnv, type Plugin } from 'vite';
import * as path from 'path';

// Production HTML ships zero loopback CSP origins. Local `vite serve` needs
// http://127.0.0.1:* / http://localhost:* for the local indexer, so re-inject
// them only for the dev server. `vite build` never runs this transform.
function devLoopbackCspPlugin(): Plugin {
  return {
    name: 'aegis-dev-loopback-csp',
    apply: 'serve',
    transformIndexHtml(html) {
      return html.replace(
        /(connect-src[^;"]*)(;)/,
        '$1 http://127.0.0.1:* http://localhost:*$2'
      );
    },
  };
}

export default defineConfig(({ mode, command }) => {
  const servicesRoot = path.resolve(__dirname, '../..');
  const env = {
    ...loadEnv(mode, servicesRoot, 'VITE_'),
    ...loadEnv(mode, __dirname, 'VITE_'),
  };
  const readEnv = (key: string): string => process.env[key] ?? env[key] ?? '';
  const apiBaseUrl = readEnv('VITE_API_BASE_URL');
  const appUrl = readEnv('VITE_APP_URL');
  const githubUrl =
    readEnv('VITE_GITHUB_URL') || 'https://github.com/tinta-protocol/tinta';
  return {
    root: __dirname,
    base: './',
    define: {
      __VITE_API_BASE_URL__: JSON.stringify(apiBaseUrl),
      __VITE_MAINNET_API_BASE_URL__: JSON.stringify(readEnv('VITE_MAINNET_API_BASE_URL')),
      __VITE_TESTNET_API_BASE_URL__: JSON.stringify(readEnv('VITE_TESTNET_API_BASE_URL')),
      // VITE_DEFAULT_NETWORK: "mainnet" | "testnet" (unset/invalid -> "testnet"
      // in apiClient.resolveDefaultNetworkMode()).
      __VITE_DEFAULT_NETWORK__: JSON.stringify(readEnv('VITE_DEFAULT_NETWORK')),
      __VITE_ENABLE_DEV_MODE__: JSON.stringify(readEnv('VITE_ENABLE_DEV_MODE')),
      __VITE_TONCONNECT_MANIFEST_URL__: JSON.stringify(
        readEnv('VITE_TONCONNECT_MANIFEST_URL')
      ),
      __VITE_APP_URL__: JSON.stringify(appUrl),
      __VITE_GITHUB_URL__: JSON.stringify(githubUrl),
    },
    build: {
      outDir: path.resolve(__dirname, '../../dist/tma'),
      emptyOutDir: true,
      target: 'es2022',
      rollupOptions: {
        input: {
          index: path.resolve(__dirname, 'index.html'),
          app: path.resolve(__dirname, 'app.html'),
        },
      },
    },
    server: {
      port: 5173,
      strictPort: false,
    },
    plugins: command === 'serve' ? [devLoopbackCspPlugin()] : [],
  };
});
