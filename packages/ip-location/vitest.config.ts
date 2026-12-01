import { defineConfig } from "vitest/config"

export default defineConfig({
  test: {
    name: "ip-location",
    include: ["src/**/*.test.ts"],
    coverage: {
      enabled: true,
      provider: "istanbul",
      include: ["src/**"],
      exclude: ["src/**/*.test.ts", "src/**/index.ts", "src/testing/**"],
      reporter: ["text-summary", ["text", { skipFull: true }]],
      thresholds: { lines: 100, branches: 100, functions: 100, statements: 100 },
    },
  },
})
