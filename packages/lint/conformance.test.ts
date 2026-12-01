import { assert, it } from "@effect/vitest"
import { Array, Effect, Schema } from "effect"

const root = "../.."

const Listed = Schema.fromJsonString(
  Schema.Array(Schema.Struct({ name: Schema.String, features: Schema.String })),
)

const text = (path: string) => Effect.promise(() => Bun.file(`${root}/${path}`).text())

const plans = Effect.gen(function* () {
  const list = yield* text("apps/conformance/suite/plans.json")
  const listed = yield* Schema.decodeEffect(Listed)(list)

  return listed.map(({ name }) => name)
})

const found = (document: string, pattern: RegExp): ReadonlyArray<string> =>
  Array.fromIterable(document.matchAll(pattern)).map(([, name = ""]) => name)

it.effect("a plan is listed once", () =>
  Effect.gen(function* () {
    const listed = yield* plans

    assert.isNotEmpty(listed)
    assert.deepStrictEqual(Array.dedupe(listed), listed)
  }),
)

it.effect("every plan has its results, and there are no others", () =>
  Effect.gen(function* () {
    const listed = yield* plans
    const results = [...new Bun.Glob("*.json").scanSync(`${root}/conformance-results`)]

    assert.sameMembers(
      results.map((file) => file.replace(/\.json$/, "")),
      [...listed],
    )
  }),
)

it.effect("the table of results has every plan and no other", () =>
  Effect.gen(function* () {
    const listed = yield* plans
    const table = yield* text("conformance-results/README.md")

    assert.sameMembers([...found(table, /^\| ([a-z0-9-]+) \| release-/gm)], [...listed])
  }),
)

it.effect("the README has every plan and no other", () =>
  Effect.gen(function* () {
    const listed = yield* plans
    const readme = yield* text("README.md")
    const [, section = ""] = readme.split("## Conformance\n")

    assert.sameMembers([...found(section, /^\| `([a-z0-9-]+)`/gm)], [...listed])
  }),
)

it.effect("the workflow runs the list itself, with nothing left out", () =>
  Effect.gen(function* () {
    const workflow = yield* text(".github/workflows/conformance.yml")

    assert.include(workflow, "jq -c 'map(.name)' apps/conformance/suite/plans.json")
    assert.include(workflow, "plan: ${{ fromJson(needs.plans.outputs.names) }}")
    assert.include(workflow, "run: bun run suite:all ${{ matrix.plan }}")
    assert.notMatch(workflow, /exclude:|continue-on-error|\bONLY\b/)
  }),
)
