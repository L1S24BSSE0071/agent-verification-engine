import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The backend serves routes with no prefix (GET /agents, POST /claims, ...).
// The frontend calls /api/* (see src/api.js) and the dev server proxies
// that to the backend, stripping the /api prefix. (`npm run preview`
// serves the production build via server.mjs, not vite preview.)
const proxy = {
  '/api': {
    target: process.env.VITE_API_PROXY_TARGET || 'http://localhost:8000',
    changeOrigin: true,
    rewrite: (path) => path.replace(/^\/api/, ''),
  },
};

export default defineConfig({
  plugins: [react()],
  server: { host: '127.0.0.1', port: 5173, proxy },
});
