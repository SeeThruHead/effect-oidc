import { defineConfig } from "vitest/config"

const shipped = [
  "client-assertion",
  "client-documents",
  "core",
  "federated-credentials",
  "grant-authorization-code",
  "grant-client-credentials",
  "grant-device",
  "grant-refresh-token",
  "http",
  "http-api",
  "keys-rotating",
  "pairwise",
  "par",
  "registration",
  "request-object",
  "implicit",
  "introspection",
  "ldap",
  "logout",
  "logout-backchannel",
  "logout-frontchannel",
  "revocation",
  "rpc",
  "scim",
  "session-management",
  "smtp",
  "store-sql",
  "totp",
  "ui-default",
  "webauthn",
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
