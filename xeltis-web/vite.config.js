import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const BACKEND = process.env.VITE_API_BASE || 'http://localhost:5001';

export default defineConfig({
  plugins: [react()],
  resolve: {
    dedupe: ['three'],
  },
  build: {
    rollupOptions: {
      // Leaflet + Leaflet.draw are loaded via CDN script tags in index.html
      // so they expose window.L and window.L.Draw as globals — exclude from bundle.
      external: ['leaflet', 'leaflet-draw'],
      output: {
        globals: {
          leaflet: 'L',
          'leaflet-draw': 'L',
        },
        manualChunks(id) {
          // Three.js is the heaviest dep — isolate it
          if (id.includes('three')) return 'vendor-three';
          // Supabase
          if (id.includes('@supabase')) return 'vendor-supabase';
          // Map libraries (leaflet excluded above)
          if (id.includes('mapbox') || id.includes('maplibre')) return 'vendor-map';
          // Lucide icons
          if (id.includes('lucide-react')) return 'vendor-lucide';
          // React core
          if (id.includes('react-dom') || id.includes('react-router')) return 'vendor-react';
          // PDF / docx generation
          if (id.includes('jspdf') || id.includes('docx') || id.includes('pdfmake')) return 'vendor-pdf';
          // Chart libraries
          if (id.includes('recharts') || id.includes('d3') || id.includes('chart.js')) return 'vendor-charts';
          // Everything else in node_modules goes to vendor-misc
          if (id.includes('node_modules')) return 'vendor-misc';
        },
      },
    },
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
