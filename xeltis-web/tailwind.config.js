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
        // Nova7 application design system
        'nova7-navy':    '#060D1A',
        'nova7-gold':    '#F5C842',
        'nova7-teal':    '#00E6B4',
        'nova7-blue':    '#3A7BD5',
        'nova7-offwhite': '#E8EAF6',
        // Enterprise corporate palette (editorial / light sections)
        'corp-navy':     '#060D1A',
        'corp-navy-800': '#0D1A30',
        'corp-navy-700': '#122040',
        'corp-gold':     '#F5C842',
        'corp-gold-700': '#C89E10',
        'corp-teal':     '#00E6B4',
        'corp-blue':     '#3A7BD5',
        'corp-blue-700': '#2560B4',
        'corp-white':    '#FFFFFF',
        'corp-off':      '#F7F8FA',
        'corp-warm':     '#F4F2EE',
        'corp-stone':    '#EFEDE8',
        'corp-muted':    '#6B7280',
        'corp-border':   '#E5E7EB',
        'corp-text':     '#111827',
        'corp-sub':      '#374151',
      },
      fontFamily: {
        heading: ['"Roboto Condensed"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        body:    ['Inter', 'ui-sans-serif', 'system-ui', 'sans-serif'],
      },
      fontSize: {
        'hero':    ['clamp(2.75rem,5vw,4.5rem)',  { lineHeight: '1.05', letterSpacing: '-0.02em' }],
        'h1':      ['clamp(2rem,3.5vw,3rem)',      { lineHeight: '1.1',  letterSpacing: '-0.015em' }],
        'h2':      ['clamp(1.5rem,2.5vw,2.25rem)', { lineHeight: '1.15', letterSpacing: '-0.01em' }],
        'h3':      ['clamp(1.125rem,2vw,1.5rem)',  { lineHeight: '1.25' }],
        'display': ['clamp(3rem,6vw,5rem)',         { lineHeight: '1.0',  letterSpacing: '-0.025em' }],
      },
      maxWidth: {
        'editorial': '90rem',
        'wide':      '86rem',
        'content':   '72rem',
        'reading':   '52rem',
      },
      spacing: {
        'section':  '5rem',
        'section-lg': '7.5rem',
      },
      animation: {
        'fade-up': 'fadeUp 0.5s ease forwards',
      },
      keyframes: {
        fadeUp: {
          from: { opacity: '0', transform: 'translateY(16px)' },
          to:   { opacity: '1', transform: 'translateY(0)' },
        }
      },
    },
  },
  plugins: [],
}
