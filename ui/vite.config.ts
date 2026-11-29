import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The build goes into the gateway crate, which embeds it (crates/gateway/src/admin/mod.rs):
// fixed file names, one script and one stylesheet, served under /ui/.
export default defineConfig({
  base: "/ui/",
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(__dirname, "src") } },
  build: {
    outDir: "../crates/gateway/src/admin/ui/dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        entryFileNames: "app.js",
        chunkFileNames: "app-[name].js",
        assetFileNames: (a) => (a.names?.[0]?.endsWith(".css") ? "app.css" : "[name][extname]"),
        inlineDynamicImports: true,
      },
    },
  },
  server: {
    // `npm run dev` against a running gateway's admin port
    proxy: Object.fromEntries(
      ["/summary", "/analytics", "/events", "/bans", "/metrics", "/inventory"].map((p) => [p, "http://127.0.0.1:9901"]),
    ),
  },
});
