import { defineConfig } from "vite";

export default defineConfig({
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      "/v1": "http://localhost:8787",
      "/proxy": "http://localhost:8787",
      "/mcp": "http://localhost:8787",
      "/.well-known": "http://localhost:8787",
      "/bootstrap.sh": "http://localhost:8787",
    },
  },
});
