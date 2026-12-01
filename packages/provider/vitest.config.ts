import { defineConfig } from "vitest/config"

const subject = Bun.env["SUBJECT"] ?? "*"

export default defineConfig({
  test: {
    name: `provider ${subject}`,
    include: [`src/${subject}/**/*.test.ts`],
    coverage: {
      enabled: Bun.env["SUBJECT"] !== undefined,
      provider: "istanbul",
      include: [`src/${subject}/**`],
      exclude: ["src/**/*.test.ts", "src/**/index.ts"],
      reportsDirectory: `coverage/${subject}`,
      reporter: [["text", { skipFull: true }]],
      thresholds: { lines: 100, branches: 100, functions: 100, statements: 100 },
    },
  },
})
