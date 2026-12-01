import { defineConfig } from "vitest/config"

const shipped = ["ber", "ip-location", "ldap", "provider", "scim", "smtp", "totp", "webauthn"]

export default defineConfig({
  test: {
    name: "end-to-end",
    include: ["test/**/*.test.ts"],
    coverage: {
      enabled: true,
      provider: "istanbul",
      allowExternal: true,
      include: shipped.map((name) => `../${name}/src/**`),
      reporter: ["text-summary", ["text", { skipFull: true }]],
      thresholds: { lines: 100, branches: 100, functions: 100, statements: 100 },
    },
  },
})
