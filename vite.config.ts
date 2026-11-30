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
});