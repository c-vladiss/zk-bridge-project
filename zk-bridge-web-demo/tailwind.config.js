/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './pages/**/*.{js,ts,jsx,tsx,mdx}',
    './components/**/*.{js,ts,jsx,tsx,mdx}',
    './app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      colors: {
        bg:       '#070B14',
        card:     '#0E1527',
        raised:   '#141E34',
        hover:    '#1A2640',
        violet:   '#6B5BD6',
        teal:     '#0ECFAD',
        amber:    '#F0A500',
        red:      '#E05A5A',
        hi:       '#EAF0FF',
        mid:      '#C8D6EF',
        muted:    '#7D94B8',
        lo:       '#3F5070',
      },
      fontFamily: {
        disp: ['Space Grotesk', 'system-ui', 'sans-serif'],
        ui:   ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      borderColor: {
        DEFAULT: 'rgba(107,91,214,0.14)',
        hi:      'rgba(107,91,214,0.45)',
      },
      animation: {
        'pulse-ring': 'pulse-ring 1.8s ease infinite',
        'particle':   'particle-travel 2.2s ease-in-out infinite',
        'spin-slow':  'spin 0.65s linear infinite',
      },
      keyframes: {
        'pulse-ring': {
          '0%, 100%': { boxShadow: '0 0 0 0 rgba(107,91,214,0.35)' },
          '50%':       { boxShadow: '0 0 0 7px transparent' },
        },
        'particle-travel': {
          '0%':   { left: '-4px', opacity: '0' },
          '8%':   { opacity: '1' },
          '92%':  { opacity: '1' },
          '100%': { left: 'calc(100% - 5px)', opacity: '0' },
        },
      },
    },
  },
  plugins: [],
};
