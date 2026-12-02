// Build of the portal single-page application (WS8). The output in
// dist/app is embedded by the Go package in this directory (assets.go) and
// served by the data plane on the portal host (ADR-0011).
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  // Every asset lives under the reserved prefix /.zeroray/, so the same
  // build also renders the denied and error pages on application hosts
  // (IF-6, reserved paths).
  base: "/.zeroray/",
  resolve: {
    alias: [
      { find: /^@zeroray\/api$/, replacement: fileURLToPath(new URL("../../api/gen/ts/src/index.ts", import.meta.url)) },
      // The WS6 remote client (IF-7) is built from source, like the API
      // client; its package exports the entry point and the on-screen
      // keyboard stylesheet (web/remote-client/package.json).
      {
        find: /^@zeroray\/remote-client\/osk\.css$/,
        replacement: fileURLToPath(new URL("../remote-client/src/osk.css", import.meta.url)),
      },
      { find: /^@zeroray\/remote-client$/, replacement: fileURLToPath(new URL("../remote-client/src/index.ts", import.meta.url)) },
    ],
    // The generated client imports openapi-fetch from api/gen/ts and the
    // remote client imports guacamole-common-js from web/remote-client;
    // resolve both from this package so no install in those folders is
    // needed (the versions are pinned to match, see deps.test.ts).
    dedupe: ["openapi-fetch", "guacamole-common-js", "react", "react-dom"],
  },
  build: {
    outDir: "dist/app",
    emptyOutDir: true,
    assetsDir: "assets",
    // No inline assets: the strict CSP allows no data: scripts or styles.
    assetsInlineLimit: 0,
    sourcemap: false,
    // No module preload polyfill: it is not needed in the supported
    // browsers (FR-ACC-01) and keeps the output free of injected code.
    modulePreload: { polyfill: false },
  },
});
