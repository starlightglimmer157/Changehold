import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

export default defineConfig(({ mode }) => {
  // Reads the repository-root .env. Only this one variable is loaded, and it is
  // used by the dev server, so nothing from that file reaches the browser.
  const env = loadEnv(mode, "..", "SENTINEL_BACKEND_URL");

  return {
    plugins: [react(), tailwindcss()],
    server: {
      port: 5173,
      strictPort: true,
      proxy: {
        "/api": {
          target: env.SENTINEL_BACKEND_URL ?? "http://127.0.0.1:8081",
          rewrite: (path) => path.replace(/^\/api/, ""),
        },
      },
    },
  };
});
