import { existsSync } from "node:fs"
import { dirname } from "node:path"
import { defineConfig, type Plugin } from "vitest/config"

const oauth = Bun.env["EFFECT_OAUTH"]

const checkout = dirname(dirname(oauth ?? "/none/oauth/index.ts"))

const fileOf = (module: string): string => {
  const file = `${checkout}/${module}.ts`

  return existsSync(file) ? file : `${checkout}/${module}/index.ts`
}

const effectFromCheckout: Plugin = {
  name: "effect-from-the-checkout",
  enforce: "pre",
  resolveId(source) {
    if (source === "effect") return `${checkout}/index.ts`
    if (!source.startsWith("effect/")) return null

    return fileOf(source.slice("effect/".length))
  },
}

export default defineConfig({
  plugins: oauth === undefined ? [] : [effectFromCheckout],
  resolve: { dedupe: ["effect"] },
  test: {
    name: "interop",
    include: ["test/**/*.test.ts"],
    testTimeout: 30_000,
    ...(oauth === undefined ? {} : { server: { deps: { inline: [/@effect\//] } } }),
  },
})
