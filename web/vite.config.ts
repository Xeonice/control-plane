import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8400",
      "/.well-known": "http://127.0.0.1:8400",
      "/healthz": "http://127.0.0.1:8400",
      "/readyz": "http://127.0.0.1:8400",
      "/openapi.json": "http://127.0.0.1:8400",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
  },
});
