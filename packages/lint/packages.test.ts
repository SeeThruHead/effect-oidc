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

it("finds the shipped packages", () => {
  assert.includeMembers(shipped, ["core/package.json", "http/package.json"])
})
