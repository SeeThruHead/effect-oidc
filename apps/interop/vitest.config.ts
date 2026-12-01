import { dirname, relative, resolve } from "node:path"
import { defineConfig, type Plugin } from "vitest/config"

const checkout = dirname(dirname(Bun.env["EFFECT_OAUTH"] ?? "/none/oauth/index.ts"))

const isInside = (path: string): boolean => !path.startsWith("..")

const onInstalledEffect: Plugin = {
  name: "effect-oauth-on-installed-effect",
  enforce: "pre",
  resolveId(source, importer = "") {
    if (!source.startsWith("..")) return null
    const module = relative(checkout, resolve(dirname(importer), source))
    if (!isInside(relative(checkout, importer)) || !isInside(module)) return null
    if (module.startsWith("oauth/")) return null

    return this.resolve(`effect/${module.replace(/\.ts$/, "")}`, import.meta.filename)
  },
}

export default defineConfig({
  plugins: [onInstalledEffect],
  resolve: { dedupe: ["effect"] },
  test: { name: "interop", include: ["test/**/*.test.ts"], testTimeout: 30_000 },
})
