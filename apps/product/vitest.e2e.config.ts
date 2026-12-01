import { defineConfig } from "vitest/config"

export default defineConfig({
  test: {
    name: "product-e2e",
    include: ["e2e/**/*.test.ts"],
    fileParallelism: false,
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
})
