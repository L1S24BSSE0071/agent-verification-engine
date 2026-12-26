import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The backend serves routes with no prefix (GET /agents, POST /claims, ...).
// The frontend calls /api/* (see src/api.js) and both the dev server and
// `vite preview` proxy that to the backend, stripping the /api prefix.
const proxy = {
  '/api': {
    target: process.env.VITE_API_PROXY_TARGET || 'http://localhost:8000',
    changeOrigin: true,
    rewrite: (path) => path.replace(/^\/api/, ''),
  },
};

export default defineConfig({
  plugins: [react()],
  server: { host: true, port: 5173, proxy },
  preview: { host: true, port: 5173, proxy },
});
