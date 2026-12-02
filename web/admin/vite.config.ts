// Build of the admin single-page application (WS7). The output in dist/app
// is embedded by the Go package in this directory (assets.go) and served by
// the control plane next to the Admin API (ADR-0031).
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const local = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  plugins: [react()],
  // Every asset lives under /ui/, so the single-page application can own
  // every other path except the Admin API under /api/ (ADR-0031).
  base: "/ui/",
  resolve: {
    alias: [
      { find: /^@zeroray\/api$/, replacement: local("../../api/gen/ts/src/index.ts") },
      { find: /^@zeroray\/ui-kit$/, replacement: local("../ui-kit/src/index.ts") },
      { find: /^@zeroray\/ui-kit\/styles\.css$/, replacement: local("../ui-kit/src/styles.css") },
    ],
    // ui-kit and api/gen/ts have no node_modules of their own; resolve
    // shared packages from this package.
    dedupe: ["openapi-fetch", "react", "react-dom", "@tanstack/react-query"],
  },
  build: {
    outDir: "dist/app",
    emptyOutDir: true,
    assetsDir: "assets",
    // No inline assets: the strict CSP allows no data: scripts or styles.
    assetsInlineLimit: 0,
    sourcemap: false,
    modulePreload: { polyfill: false },
    chunkSizeWarningLimit: 1024,
  },
});
