/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // Legacy tokens (kept for backward compatibility)
        'xeltis-gold': '#F5C842',
        'xeltis-dark': '#060D1A',
        'xeltis-gray': '#1F2937',
        // Nova7 design system tokens
        'nova7-navy':    '#060D1A',
        'nova7-gold':    '#F5C842',
        'nova7-teal':    '#00E6B4',
        'nova7-blue':    '#3A7BD5',
        'nova7-offwhite': '#E8EAF6',
      },
      fontFamily: {
        heading: ['"Roboto Condensed"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
      },
    },
  },
  plugins: [],
}