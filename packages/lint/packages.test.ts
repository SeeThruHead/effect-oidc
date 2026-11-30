import { assert, it } from "@effect/vitest"
import { Effect, Schema } from "effect"

const internal = new Set(["lint", "proofs", "tests"])

const Manifest = Schema.fromJsonString(
  Schema.Struct({ dependencies: Schema.Record(Schema.String, Schema.String) }),
)

const isOurs = (name: string): boolean =>
  name === "effect" || name.startsWith("@effect/") || name.startsWith("@effect-oidc/")

const shipped = [...new Bun.Glob("*/package.json").scanSync("..")].filter(
  (path) => !internal.has(path.split("/")[0] ?? ""),
)

it.effect.each(shipped)(
  "%s depends on Effect and on these packages only",
  Effect.fn(function* (path) {
    const text = yield* Effect.promise(() => Bun.file(`../${path}`).text())
    const { dependencies } = yield* Schema.decodeEffect(Manifest)(text)
    const foreign = Object.keys(dependencies).filter((name) => !isOurs(name))

    assert.deepStrictEqual(foreign, [])
  }),
)

const modulesOf = (name: string): ReadonlyArray<string> =>
  [...new Bun.Glob("*.ts").scanSync(`../${name}/src`)]
    .filter((file) => file !== "index.ts")
    .map((file) => file.replace(/\.ts$/, ""))

const lineFor = (module: string): string => `export * as ${module} from "./${module}.ts"\n`

it.effect.each(shipped.map((path) => path.split("/")[0] ?? ""))(
  "%s has an entry point with every module",
  Effect.fn(function* (name) {
    const index = yield* Effect.promise(() => Bun.file(`../${name}/src/index.ts`).text())
    const lines = index.split(/(?<=\n)/)

    assert.sameMembers(lines, modulesOf(name).map(lineFor))
  }),
)

it("finds the shipped packages", () => {
  assert.includeMembers(shipped, ["core/package.json", "http/package.json"])
})
