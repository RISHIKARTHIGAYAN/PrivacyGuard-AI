/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#06090f',
        charcoal: '#0b1019',
        panel: '#101724',
        borderdim: '#1c2638',
        cyan: {
          neon: '#06b6d4',
          glow: '#22d3ee',
        },
        violet: {
          ai: '#8b5cf6',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'monospace'],
      },
    },
  },
  plugins: [],
}
