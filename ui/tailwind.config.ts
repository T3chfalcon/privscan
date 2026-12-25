import type { Config } from "tailwindcss";

// Every colour is a CSS variable so the light (paper) and dark (#111214) themes share classes.
const v = (name: string) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  darkMode: "class",
  theme: {
    colors: {
      transparent: "transparent",
      current: "currentColor",
      canvas: v("canvas"),
      surface: v("surface"),
      sunken: v("sunken"),
      line: v("line"),
      "line-strong": v("line-strong"),
      ink: v("ink"),
      muted: v("muted"),
      subtle: v("subtle"),
      accent: v("accent"),
      critical: v("critical"),
      high: v("high"),
      medium: v("medium"),
      low: v("low"),
      info: v("info"),
      ok: v("ok"),
    },
    fontFamily: {
      sans: ["Inter", "ui-sans-serif", "system-ui", "-apple-system", "Segoe UI", "Helvetica Neue", "Arial", "sans-serif"],
      mono: ["JetBrains Mono", "SF Mono", "ui-monospace", "Menlo", "Consolas", "Liberation Mono", "monospace"],
    },
    extend: {
      fontSize: { "2xs": ["0.6875rem", { lineHeight: "1rem" }] },
      letterSpacing: { label: "0.06em" },
      transitionTimingFunction: { out: "cubic-bezier(0.2, 0, 0, 1)" },
    },
  },
  plugins: [],
} satisfies Config;
