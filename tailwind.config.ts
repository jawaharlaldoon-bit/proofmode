import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./lib/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        ink: "#172033",
        steel: "#475569",
        line: "#e2e8f0",
        paper: "#f8fafc",
        signal: "#315ba8",
        pass: "#047857",
        warn: "#a16207",
        fail: "#dc2626",
        mint: "#ecfdf5",
        amber: "#fffbeb",
        rose: "#fef2f2",
      },
      boxShadow: {
        panel: "0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px rgba(15, 23, 42, 0.035)",
      },
    },
  },
  plugins: [],
};

export default config;
