import { defineConfig } from "vitest/config"

export default defineConfig({
  resolve: { dedupe: ["effect"] },
  test: { name: "interop", include: ["test/**/*.test.ts"], testTimeout: 30_000 },
})
