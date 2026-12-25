import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The production bundle is written into the Python package so `privscan ui` can serve it.
export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "../privscan/ui_dist",
    emptyOutDir: true,
    sourcemap: false,
    target: "es2020",
  },
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8737" },
  },
});
