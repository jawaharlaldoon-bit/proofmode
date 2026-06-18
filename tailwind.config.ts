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
        ink: "#111827",
        steel: "#334155",
        line: "#d8dee8",
        paper: "#f8fafc",
        signal: "#2563eb",
        pass: "#0f766e",
        warn: "#b45309",
        fail: "#b91c1c",
        mint: "#d1fae5",
        amber: "#fef3c7",
        rose: "#fee2e2",
      },
      boxShadow: {
        panel: "0 1px 2px rgba(15, 23, 42, 0.06)",
      },
    },
  },
  plugins: [],
};

export default config;
