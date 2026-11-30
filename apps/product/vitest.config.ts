import { defineConfig } from "vitest/config"

export default defineConfig({
  test: { name: "product", include: ["test/**/*.test.ts"], testTimeout: 20_000 },
})
