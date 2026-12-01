import { BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Array, Effect, FileSystem } from "effect"
import { build, sources, write } from "../src/Site.ts"

const root = new URL("../../..", import.meta.url).pathname.replace(/\/$/, "")

const all = (text: string, pattern: RegExp): ReadonlyArray<string> =>
  Array.fromIterable(text.matchAll(pattern)).map(([, found = ""]) => found)

const siteWith = Effect.fnUntraced(function* (readme: string) {
  const files = yield* FileSystem.FileSystem
  const directory = yield* files.makeTempDirectoryScoped()
  yield* Effect.forEach(
    [
      ...sources.map(({ file }) => file),
      "apps/server/example.yaml",
      "apps/examples/src/a.ts",
      "packages/a/src/A.ts",
    ],
    Effect.fnUntraced(function* (file) {
      yield* files.makeDirectory(`${directory}/${file.split("/").slice(0, -1).join("/")}`, {
        recursive: true,
      })
      yield* files.writeFileString(`${directory}/${file}`, file === "README.md" ? readme : "x: 1\n")
    }),
  )

  return yield* build(directory)
})

layer(BunServices.layer)("the documentation site", (it) => {
  it.effect("has every page in the folder of documents", () =>
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const documents = yield* files.readDirectory(`${root}/docs`)

      assert.includeMembers(
        sources.map(({ file }) => file),
        documents.map((name) => `docs/${name}`),
      )
    }),
  )

  it.effect("links only to pages and places it has", () =>
    Effect.gen(function* () {
      const pages = yield* build(root)
      const places = pages.flatMap(({ address, html }) => [
        address,
        ...all(html, /id="([^"]+)"/g).map((id) => `${address}#${id}`),
      ])
      const links = pages.flatMap(({ address, html }) =>
        all(html, /href="([^"]+)"/g)
          .filter((href) => !href.startsWith("https:"))
          .map((href) => (href.startsWith("#") ? `${address}${href}` : href)),
      )
      const broken = links.filter((link) => !places.includes(link))

      assert.deepStrictEqual(broken, [])
    }),
  )

  it.effect("is whole: no script, nothing loaded from elsewhere, all code highlighted", () =>
    Effect.gen(function* () {
      const pages = yield* build(root)
      const text = pages.map(({ html }) => html).join("")
      const blocks = all(text, /<pre([^>]*)>/g)

      assert.notMatch(text, /<script|<link|@import|src="/)
      assert.isAbove(blocks.length, 5)
      assert.isTrue(blocks.every((attributes) => attributes.includes("shiki")))
      assert.include(text, "light-dark(")
    }),
  )

  it.effect("is not built with a broken link or code of no language", () =>
    Effect.gen(function* () {
      const link = yield* Effect.flip(siteWith("[gone](docs/gone.md)"))
      const code = yield* Effect.flip(siteWith("```\nplain\n```\n"))
      const unknown = yield* Effect.flip(siteWith("```klingon\nplain\n```\n"))

      assert.deepStrictEqual(
        [link, code, unknown].map(({ _tag }) => _tag),
        ["SiteBroken", "SiteBroken", "SiteBroken"],
      )
      assert.include(link.message, "docs/gone.md")
    }),
  )

  it.effect("leaves out badges, which would be loaded from elsewhere", () =>
    Effect.gen(function* () {
      const badge = "[![check](https://example.com/a.svg)](https://example.com/a)"
      const [page] = yield* siteWith(`# Title\n\n${badge}\n${badge}\n\nText\n`)
      const html = page?.html ?? ""

      assert.notInclude(html, "example.com")
      assert.include(html, "<p>Text</p>")
    }),
  )

  it.effect("shows code as it was written", () =>
    Effect.gen(function* () {
      const [page] = yield* siteWith("```ts\nconst a = '<b>$&' && \"c\"\n```\n")
      const text = (page?.html ?? "")
        .replaceAll(/<style>.*?<\/style>/gs, "")
        .replaceAll(/<[^>]+>/g, "")

      assert.include(text, `const a = '&#x3C;b>$&#x26;' &#x26;&#x26; "c"`)
    }),
  )

  it.effect("lists what every shipped package exports, and no other", () =>
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const pages = yield* build(root)
      const folders = yield* files.readDirectory(`${root}/packages`)
      const reference = pages.find(({ address }) => address === "packages.html")
      const html = reference?.html ?? ""
      const headings = all(html, /<h2 id="([^"]+)"/g)
      const unshipped = folders.filter((name) => !headings.includes(name))

      assert.sameMembers(unshipped, ["end-to-end", "lint", "proofs"])
      assert.include(html, "<code>provider/storage/Records</code>")
      assert.include(html, "<code>Outgoing</code>")
    }),
  )

  it.effect("is written to a folder", () =>
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const directory = yield* files.makeTempDirectoryScoped()
      const count = yield* write(root, `${directory}/site`)
      const written = yield* files.readDirectory(`${directory}/site`)

      assert.strictEqual(written.length, count)
      assert.include(written, "index.html")
    }),
  )
})
