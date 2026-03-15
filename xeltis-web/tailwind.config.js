/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        'xeltis-gold': '#FFD700',
        'xeltis-dark': '#000000',
        'xeltis-gray': '#1F2937',
      }
    },
  },
  plugins: [],
}