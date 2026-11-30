import { defineConfig } from "vitest/config"

export default defineConfig({
  test: { name: "examples", include: ["test/**/*.test.ts"], testTimeout: 20_000 },
})
