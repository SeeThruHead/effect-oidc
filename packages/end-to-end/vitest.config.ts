import { defineConfig } from "vitest/config"

const coveredAlone = ["feature"]

export default defineConfig({
  test: {
    name: "end-to-end",
    include: ["test/**/*.test.ts"],
    coverage: {
      enabled: true,
      provider: "istanbul",
      allowExternal: true,
      include: ["../provider/src/**"],
      exclude: [
        "../provider/src/**/*.test.ts",
        "../provider/src/testing/**",
        ...coveredAlone.map((subject) => `../provider/src/${subject}/**`),
      ],
      reporter: ["text-summary", ["text", { skipFull: true }]],
      thresholds: { lines: 100, branches: 100, functions: 100, statements: 100 },
    },
  },
})
