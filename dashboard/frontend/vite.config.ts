import {defineConfig} from "vite";
import react from "@vitejs/plugin-react";
import {fileURLToPath} from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));

// The dashboard is served by kubeseek-server --dashboard from the same
// origin as the API. In development the Vite server proxies /api to a
// local kubeseek-server (KUBESEEK_API, default 127.0.0.1:8080). The proxy
// keeps the Host header of the page, so the server's same-origin check
// passes for requests the page makes.
export default defineConfig({
  base: "./",
  plugins: [react()],
  resolve: {alias: {"@": root + "src"}},
  css: {postcss: root},
  server: {proxy: {"/api": process.env.KUBESEEK_API || "http://127.0.0.1:8080"}},
  build: {outDir: root + "dist", emptyOutDir: true},
});
