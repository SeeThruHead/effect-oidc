import { assert, it } from "@effect/vitest"
import { Array, Effect, Schema } from "effect"

const unshipped = new Set(["end-to-end", "lint", "proofs"])

const Manifest = Schema.fromJsonString(
  Schema.Struct({
    license: Schema.String,
    dependencies: Schema.Record(Schema.String, Schema.String),
    exports: Schema.Record(Schema.String, Schema.String),
  }),
)

const isOurs = (name: string): boolean =>
  name === "effect" || name.startsWith("@effect/") || name.startsWith("@effect-oidc/")

const shipped = [...new Bun.Glob("*/package.json").scanSync("..")]
  .map((path) => path.split("/")[0] ?? "")
  .filter((name) => !unshipped.has(name))

const manifestOf = Effect.fnUntraced(function* (name: string) {
  const text = yield* Effect.promise(() => Bun.file(`../${name}/package.json`).text())

  return yield* Schema.decodeEffect(Manifest)(text)
})

const HIDDEN = /\.test\.ts$|(?:^|\/)internal\/|^[^/]+\/testing\//

const isPublic = (file: string): boolean => !HIDDEN.test(file)

const filesIn = (name: string): ReadonlyArray<string> =>
  [...new Bun.Glob("**/*.ts").scanSync(`../${name}/src`)].filter(isPublic)

const isEntry = (file: string): boolean => /(?:^|\/)index\.ts$/.test(file)

const addressOf = (file: string): string =>
  isEntry(file) ? `./${file}`.replace(/\/index\.ts$/, "") : `./${file}`.replace(/\.ts$/, "")

const nameOf = (file: string): string => file.replace(/^.*\//, "").replace(/\.ts$/, "")

const folderOf = (file: string): string => file.replace(/[^/]+$/, "")

const lineFor = (file: string): string =>
  `export * as ${nameOf(file)} from "./${nameOf(file)}.ts"\n`

it.effect.each(shipped)(
  "%s depends on Effect and on these packages only",
  Effect.fn(function* (name) {
    const { dependencies } = yield* manifestOf(name)
    const foreign = Object.keys(dependencies).filter((each) => !isOurs(each))

    assert.deepStrictEqual(foreign, [])
  }),
)

it.effect.each(shipped)(
  "%s says its licence",
  Effect.fn(function* (name) {
    const { license } = yield* manifestOf(name)

    assert.strictEqual(license, "MIT")
  }),
)

it.effect("the provider depends on Effect alone", () =>
  Effect.gen(function* () {
    const { dependencies } = yield* manifestOf("provider")

    assert.deepStrictEqual(Object.keys(dependencies), ["effect"])
  }),
)

it.effect.each(shipped)(
  "%s exports each public module by name, and nothing internal",
  Effect.fn(function* (name) {
    const { exports } = yield* manifestOf(name)
    const listed = filesIn(name).map((file): [string, string] => [addressOf(file), `./src/${file}`])

    assert.deepStrictEqual(exports, Object.fromEntries(listed))
  }),
)

it.effect.each(shipped)(
  "every folder of %s has an entry point with each of its public modules",
  Effect.fn(function* (name) {
    const files = filesIn(name)
    const modules = files.filter((file) => !isEntry(file))
    const folders = Array.dedupe(modules.map(folderOf))
    const written = yield* Effect.forEach(folders, (folder) =>
      Effect.promise(() => Bun.file(`../${name}/src/${folder}index.ts`).text()),
    )
    const wanted = folders.map((folder) =>
      modules
        .filter((file) => folderOf(file) === folder)
        .toSorted()
        .map(lineFor)
        .join(""),
    )

    assert.deepStrictEqual(written, wanted)
  }),
)

const Rules = Schema.fromJsonString(
  Schema.Struct({
    overrides: Schema.Array(Schema.Struct({ files: Schema.Array(Schema.String) })),
  }),
)

const CORE = /^\*\*\/provider\/src\/([a-z-]+)\/\*\*$/

const FEATURE = /\.\.\/([a-z-]+)\/\*\*/g

const matched = (texts: ReadonlyArray<string>, pattern: RegExp): ReadonlyArray<string> =>
  texts.flatMap((text) => pattern.exec(text)?.slice(1, 2) ?? [])

it.effect("every folder of the provider is of the core or a feature, to the lint rules", () =>
  Effect.gen(function* () {
    const text = yield* Effect.promise(() => Bun.file("oxlintrc.json").text())
    const { overrides } = yield* Schema.decodeEffect(Rules)(text)
    const core = matched(
      overrides.flatMap(({ files }) => files),
      CORE,
    )
    const features = [...text.matchAll(FEATURE)].map(([, name = ""]) => name)
    const folders = filesIn("provider").flatMap((file) => file.split("/").slice(0, -1).slice(0, 1))
    const inside = Array.difference(Array.dedupe(folders), ["testing"])
    const known = Array.dedupe([...core, ...features])

    assert.isNotEmpty(core)
    assert.deepStrictEqual(Array.difference(inside, known), [])
    assert.deepStrictEqual(Array.intersection(core, features), [])
  }),
)

it("finds the shipped packages", () => {
  assert.includeMembers(shipped, ["provider", "smtp"])
})
