import { defineConfig } from "vitest/config";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Runs network scripts (e.g. the Wellknown registry scan) with the app's module aliases. Not part of `npm test`. */
export default defineConfig({
  test: {
    environment: "node",
    include: ["scripts/**/*.scan.ts"],
    testTimeout: 60 * 60 * 1000,
  },
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
});
