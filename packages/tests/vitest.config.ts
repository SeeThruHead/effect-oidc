import { defineConfig } from "vitest/config"

const shipped = [
  "core",
  "grant-authorization-code",
  "grant-refresh-token",
  "http",
  "introspection",
  "logout",
  "logout-backchannel",
  "logout-frontchannel",
  "revocation",
  "session-management",
  "ui-default",
]

export default defineConfig({
  test: {
    name: "tests",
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
