import { dirname, resolve as resolvePath } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cloudflare } from '@cloudflare/vite-plugin';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const projectRoot = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  plugins: [cloudflare(), react()],
  resolve: {
    dedupe: ['react', 'react-dom'],
    alias: {
      react: resolvePath(projectRoot, 'node_modules/react'),
      'react-dom': resolvePath(projectRoot, 'node_modules/react-dom'),
    },
  },
  build: {
    emptyOutDir: true,
    rollupOptions: {
      input: 'apps/id/client/index.html',
      output: {
        entryFileNames: 'assets/main.js',
        chunkFileNames: 'assets/[name]-[hash].js',
        assetFileNames: (assetInfo) => assetInfo.names?.some((name) => name.endsWith('.css'))
          ? 'assets/styles.css'
          : 'assets/[name]-[hash][extname]',
      },
    },
  },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8787',
      '/interaction': 'http://127.0.0.1:8787',
      '/auth': 'http://127.0.0.1:8787',
      '/token': 'http://127.0.0.1:8787',
      '/jwks': 'http://127.0.0.1:8787',
      '/me': 'http://127.0.0.1:8787',
    },
  },
});