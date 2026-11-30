import { cloudflare } from '@cloudflare/vite-plugin';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [cloudflare(), react()],
  build: {
    emptyOutDir: true,
    rollupOptions: {
      input: 'apps/id/client/index.html',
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