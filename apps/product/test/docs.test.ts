import { BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Array, Effect, FileSystem, Order } from "effect"

const SETTING = /"((?:OIDC|OTEL)_[A-Z_]+|PORT)"/g

const ROW = /^\| `((?:OIDC|OTEL)_[A-Z_]+|PORT)`/gm

const MODULE = /`([a-z-]+\/[A-Z]\w+)`/g

const unlisted = ["end-to-end", "internal", "lint", "proofs", "provider", "testing"]

const root = new URL("../../../", import.meta.url).pathname

const namesIn = (text: string, pattern: RegExp): ReadonlyArray<string> =>
  Array.fromIterable(text.matchAll(pattern)).flatMap(([, name = ""]) => [name])

const sorted = (names: ReadonlyArray<string>) => Array.sort(Array.dedupe(names), Order.String)

layer(BunServices.layer)("the product's documentation", (it) => {
  it.effect("has every setting there is, and no other", () =>
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const directory = `${root}apps/product/src/app`
      const sources = yield* files.readDirectory(directory)
      const texts = yield* Effect.forEach(sources, (name) =>
        files.readFileString(`${directory}/${name}`),
      )
      const page = yield* files.readFileString(`${root}docs/product.md`)
      const read = sorted(texts.flatMap((text) => namesIn(text, SETTING)))

      assert.deepStrictEqual(sorted(namesIn(page, ROW)), read)
    }),
  )

  it.effect("names only layers there are, every package and every folder of the provider", () =>
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const page = yield* files.readFileString(`${root}docs/features.md`)
      const packages = yield* files.readDirectory(`${root}packages`)
      const provider = `${root}packages/provider/src`
      const inside = yield* files.readDirectory(provider)
      const folders = inside.filter((name) => !name.endsWith(".ts"))
      const shipped = Array.difference([...packages, ...folders], unlisted)
      const modules = namesIn(page, MODULE)
      const missing = yield* Effect.filter(modules, (name) =>
        Effect.map(
          Effect.all([
            files.exists(`${provider}/${name}.ts`),
            files.exists(`${root}packages/${name.replace("/", "/src/")}.ts`),
          ]),
          (found) => !found.includes(true),
        ),
      )
      const unnamed = shipped.filter((name) => !new RegExp(`\`${name}[\`/]`).test(page))

      assert.deepStrictEqual(missing, [])
      assert.deepStrictEqual(unnamed, [])
    }),
  )
})
