/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: 'class',
  content: [
    "./src/**/*.{html,ts}",
  ],
  theme: {
    extend: {
      colors: {
        background: {
          DEFAULT: '#090d16',
          secondary: '#0e1524',
          card: '#121b2d',
          elevated: '#172238',
          hover: '#1d2c47'
        },
        border: {
          subtle: '#1e2c45',
          DEFAULT: '#253755',
          strong: '#334b73'
        },
        argus: {
          dark: '#070a12',
          surface: '#0f172a',
          card: '#131e33',
          border: '#1f2e4d',
          accent: '#0284c7',
          cyan: '#06b6d4',
          emerald: '#10b981',
          amber: '#f59e0b',
          rose: '#f43f5e',
          crimson: '#ef4444'
        },
        aarya: {
          dark: '#070a12',
          surface: '#0f172a',
          card: '#131e33',
          border: '#1f2e4d',
          accent: '#0284c7',
          cyan: '#06b6d4',
          emerald: '#10b981',
          amber: '#f59e0b',
          rose: '#f43f5e',
          crimson: '#ef4444'
        },
        sentinel: {
          dark: '#070a12',
          surface: '#0f172a',
          card: '#131e33',
          border: '#1f2e4d',
          accent: '#0284c7',
          cyan: '#06b6d4',
          emerald: '#10b981',
          amber: '#f59e0b',
          rose: '#f43f5e',
          crimson: '#ef4444'
        }
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'Consolas', 'Courier New', 'monospace']
      }
    },
  },
  plugins: [],
}
