import { defineConfig, loadEnv } from 'vite';
import * as path from 'path';

export default defineConfig(({ mode }) => {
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
  };
});
