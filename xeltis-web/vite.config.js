import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const BACKEND = process.env.VITE_API_BASE || 'http://localhost:5001';

export default defineConfig({
  plugins: [
    react(),
    // leaflet-draw (1.0.4) is a bare global script: it uses `L` as a free variable
    // with no import or UMD wrapper. Inject `import L from 'leaflet'` so the bundler
    // can resolve it.
    {
      name: 'fix-leaflet-draw-global',
      enforce: 'pre',
      transform(code, id) {
        if (!id.includes('leaflet-draw') || !id.includes('node_modules') || !id.endsWith('.js')) return;
        return { code: `import L from 'leaflet';\n${code}`, map: null };
      },
    },
  ],
  resolve: {
    dedupe: ['three'],
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('three')) return 'vendor-three';
          if (id.includes('@supabase')) return 'vendor-supabase';
          if (id.includes('leaflet') || id.includes('mapbox') || id.includes('maplibre')) return 'vendor-map';
          if (id.includes('lucide-react')) return 'vendor-lucide';
          if (id.includes('react-dom') || id.includes('react-router')) return 'vendor-react';
          if (id.includes('jspdf') || id.includes('docx') || id.includes('pdfmake')) return 'vendor-pdf';
          if (id.includes('recharts') || id.includes('d3') || id.includes('chart.js')) return 'vendor-charts';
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
