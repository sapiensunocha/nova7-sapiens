import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  // This proxy handles local development
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:5001', 
        changeOrigin: true,
        secure: false,
      }
    }
  },
  // This proxy handles the Railway production environment
  preview: {
    allowedHosts: true,
    proxy: {
      '/api': {
        target: 'http://nova7x.railway.internal:8080', // Your private Backend!
        changeOrigin: true,
        secure: false,
      }
    }
  }
})