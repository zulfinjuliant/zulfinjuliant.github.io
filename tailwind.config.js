const jp = (name) => `rgb(var(--${name}) / <alpha-value>)`;
module.exports = {
  content: ['./index.html'],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: { sans: ['Noto Sans JP', 'sans-serif'], serif: ['Shippori Mincho', 'serif'] },
      colors: { paper: jp('paper'), card: jp('card'), ink: jp('ink'), mute: jp('mute'), shu: jp('shu'), ai: jp('ai'), kin: jp('kin') },
      animation: { float: 'float 6s ease-in-out infinite', 'fade-in': 'fadeIn 0.8s ease-out forwards' },
      keyframes: {
        float: { '0%, 100%': { transform: 'translateY(0)' }, '50%': { transform: 'translateY(-12px)' } },
        fadeIn: { '0%': { opacity: '0' }, '100%': { opacity: '1' } }
      }
    }
  }
};
