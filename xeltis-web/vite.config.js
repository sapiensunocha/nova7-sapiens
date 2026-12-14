import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const BACKEND = process.env.VITE_API_BASE || 'http://localhost:5001';

export default defineConfig({
  plugins: [react()],
  resolve: {
    dedupe: ['three'],
  },
  server: {
    fs: { allow: ['..'] },
    proxy: {
      '/api': {
        target: BACKEND,
        changeOrigin: true,
        secure: true,
      }
    }
  },
  preview: {
    allowedHosts: true,
    proxy: {
      '/api': {
        target: BACKEND,
        changeOrigin: true,
        secure: true,
      }
    }
  }
})