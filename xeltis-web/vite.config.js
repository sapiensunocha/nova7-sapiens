import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    // FIX: This allows Vite to access the node_modules in the parent folder
    fs: {
      allow: ['..'] 
    },
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:5003', 
        changeOrigin: true,
        secure: false,
      }
    }
  },
  preview: {
    allowedHosts: true,
    proxy: {
      '/api': {
        target: 'http://nova7x.railway.internal:8080',
        changeOrigin: true,
        secure: false,
      }
    }
  }
})