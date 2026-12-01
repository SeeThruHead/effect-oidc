import { Array, Effect, FileSystem, Option, Schema } from "effect"
import { codeToHtml } from "shiki"

export class SiteBroken extends Schema.TaggedError<SiteBroken, { readonly brand: unique symbol }>()(
  "SiteBroken",
  { page: Schema.String, reason: Schema.String },
) {
  override get message() {
    return `${this.page}: ${this.reason}`
  }
}

type Source = { readonly title: string; readonly file: string; readonly address: string }

export const sources: ReadonlyArray<Source> = [
  { title: "Overview", file: "README.md", address: "index.html" },
  { title: "Guide", file: "docs/guide.md", address: "guide.html" },
  { title: "Features", file: "docs/features.md", address: "features.html" },
  { title: "Protecting an API", file: "docs/apis.md", address: "apis.html" },
  { title: "Storing", file: "docs/storing.md", address: "storing.html" },
  { title: "Security", file: "docs/security.md", address: "security.html" },
  { title: "Reporting a problem", file: "SECURITY.md", address: "reporting.html" },
  { title: "The product", file: "docs/product.md", address: "product.html" },
  { title: "Moving from Pocket ID", file: "docs/moving-from-pocket-id.md", address: "moving.html" },
  { title: "Design", file: "docs/design.md", address: "design.html" },
  { title: "Conformance", file: "conformance-results/README.md", address: "conformance.html" },
]

const EXAMPLES = { title: "Examples", address: "examples.html" }

const REFERENCE = { title: "Packages", address: "packages.html" }

const unshipped = ["end-to-end", "lint", "proofs"]

const EXAMPLE_FOLDER = "apps/examples/src"

const SERVER_EXAMPLE = "apps/server/example.yaml"

export type Page = { readonly address: string; readonly html: string }

const style = `
:root { color-scheme: light dark; --back: light-dark(#fff, #14161a); --panel: light-dark(#f4f5f7, #1d2026); --text: light-dark(#16181d, #eceef2); --soft: light-dark(#5b6270, #a3aab8); --line: light-dark(#d5d9e0, #363b45); --link: light-dark(#3056d3, #8aa5ff) }
* { box-sizing: border-box }
body { margin: 0; font: 1rem/1.6 system-ui, sans-serif; background: var(--back); color: var(--text) }
.frame { display: grid; grid-template-columns: 14rem minmax(0, 1fr); max-width: 78rem; margin: 0 auto }
nav { padding: 1.5rem 1rem; border-right: 1px solid var(--line) }
nav a { display: block; padding: .25rem .5rem; border-radius: .375rem; color: var(--text); text-decoration: none }
nav a[aria-current] { background: var(--panel); font-weight: 600 }
main { padding: 1.5rem 2rem 4rem; max-width: 60rem }
h1 { margin: 0 0 1rem; font-size: 1.5rem }
h2 { margin: 2rem 0 .5rem; font-size: 1.2rem }
h3 { margin: 1.5rem 0 .5rem; font-size: 1.05rem }
a { color: var(--link) }
code, pre { font: .875rem/1.5 ui-monospace, monospace }
:not(pre) > code { padding: .05rem .3rem; border-radius: .25rem; background: var(--panel); overflow-wrap: anywhere }
pre { padding: .875rem 1rem; overflow-x: auto; border: 1px solid var(--line); border-radius: .5rem }
.wide { overflow-x: auto }
table { border-collapse: collapse; width: 100% }
th, td { padding: .4rem .75rem .4rem 0; text-align: left; vertical-align: top; border-bottom: 1px solid var(--line) }
td code { white-space: nowrap }
th { font-size: .8125rem; color: var(--soft) }
:focus-visible { outline: 2px solid var(--link); outline-offset: 2px }
@media (max-width: 48rem) { .frame { display: block } nav { display: flex; flex-wrap: wrap; padding: .75rem; border-right: 0; border-bottom: 1px solid var(--line) } main { padding: 1rem } }
`

const entities: Readonly<Record<string, string>> = {
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#39;": "'",
  "&amp;": "&",
}

const unescaped = (html: string): string =>
  html.replaceAll(/&(?:lt|gt|quot|#39|amp);/g, (entity) => entities[entity] ?? entity)

const escaped = (text: string): string =>
  text.replaceAll(/[&<>"]/g, (character) => `&#${character.codePointAt(0)};`)

const highlighted = Effect.fnUntraced(function* (page: string, code: string, language: string) {
  if (language === "")
    return yield* new SiteBroken({ page, reason: "a block of code names no language" })

  return yield* Effect.tryPromise({
    try: () =>
      codeToHtml(code.trimEnd(), {
        lang: language,
        themes: { light: "github-light-high-contrast", dark: "github-dark-high-contrast" },
        defaultColor: "light-dark()",
      }),
    catch: (cause) => new SiteBroken({ page, reason: `${language}: ${String(cause)}` }),
  })
})

const BLOCK = /<pre><code(?: class="language-([\w-]+)")?>([\s\S]*?)<\/code><\/pre>/g

type Block = { readonly whole: string; readonly language: string; readonly code: string }

const blocksIn = (html: string): ReadonlyArray<Block> =>
  Array.fromIterable(html.matchAll(BLOCK)).map(([whole, language = "", code = ""]) => ({
    whole,
    language,
    code: unescaped(code),
  }))

const withCode = Effect.fnUntraced(function* (page: string, html: string) {
  const blocks = yield* Effect.forEach(blocksIn(html), ({ code, language, whole }) =>
    Effect.map(highlighted(page, code, language), (shown) => ({ shown, whole })),
  )

  return blocks.reduce((all, { shown, whole }) => all.replace(whole, () => shown), html)
})

const resolved = (file: string, href: string): string =>
  new URL(href, `file:///${file}`).pathname.slice(1)

const slug = (path: string): string => path.replaceAll(/[^A-Za-z0-9]+/g, "-").toLowerCase()

const addressOf = (path: string, examples: ReadonlyArray<string>): Option.Option<string> => {
  const page = Array.findFirst(sources, ({ file }) => file === path)
  const example = Array.findFirst(examples, (each) => each === path || each.startsWith(`${path}/`))

  return Option.orElse(
    Option.map(page, ({ address }) => address),
    () => Option.map(example, (each) => `${EXAMPLES.address}#${slug(each)}`),
  )
}

const LINK = /href="([^"]+)"/g

const isElsewhere = (href: string): boolean => /^(?:https:|#)/.test(href)

const withLinks = Effect.fnUntraced(function* (
  file: string,
  html: string,
  examples: ReadonlyArray<string>,
) {
  const hrefs = Array.dedupe(Array.fromIterable(html.matchAll(LINK)).map(([, href = ""]) => href))
  const local = hrefs.filter((href) => !isElsewhere(href))
  const missing = local.filter((href) => Option.isNone(addressOf(resolved(file, href), examples)))
  if (missing.length > 0)
    return yield* new SiteBroken({ page: file, reason: `it links to ${missing.join(", ")}` })

  return html.replaceAll(LINK, (whole, href: string) =>
    Option.match(isElsewhere(href) ? Option.none() : addressOf(resolved(file, href), examples), {
      onNone: () => whole,
      onSome: (address) => `href="${address}"`,
    }),
  )
})

const BADGES = /<p>(?:\s*<a [^>]*><img [^>]*><\/a>)+\s*<\/p>/g

const withoutBadges = (html: string): string => html.replaceAll(BADGES, "")

const withTables = (html: string): string =>
  html.replaceAll("<table>", '<div class="wide"><table>').replaceAll("</table>", "</table></div>")

const tab =
  (current: string) =>
  ({ address, title }: Pick<Source, "address" | "title">): string =>
    `<a href="${address}"${address === current ? ' aria-current="page"' : ""}>${title}</a>`

const framed = (address: string, title: string, body: string): Page => ({
  address,
  html: `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title} - effect-oidc</title><style>${style}</style></head><body><div class="frame"><nav aria-label="Pages">${[...sources, REFERENCE, EXAMPLES].map(tab(address)).join("")}</nav><main>${body}</main></div></body></html>\n`,
})

const examplePaths = Effect.fnUntraced(function* (root: string) {
  const files = yield* FileSystem.FileSystem
  const found = yield* files.readDirectory(`${root}/${EXAMPLE_FOLDER}`, { recursive: true })
  const code = found
    .filter((path) => path.endsWith(".ts"))
    .map((path) => `${EXAMPLE_FOLDER}/${path}`)

  return [...code.toSorted(), SERVER_EXAMPLE]
})

const languageOf = (path: string): string => (path.endsWith(".yaml") ? "yaml" : "ts")

const exampleSection = Effect.fnUntraced(function* (root: string, path: string) {
  const files = yield* FileSystem.FileSystem
  const code = yield* files.readFileString(`${root}/${path}`)
  const shown = yield* highlighted(path, code, languageOf(path))

  return `<h2 id="${slug(path)}">${escaped(path)}</h2>${shown}`
})

const EXPORTED = /^export (?:declare )?(?:const|class|type|function) (\w+)/gm

const HIDDEN = /(?:^|\/)(?:index\.ts$|internal\/|testing\/)|\.test\.ts$/

const exportsIn = (code: string): ReadonlyArray<string> =>
  Array.dedupe(Array.fromIterable(code.matchAll(EXPORTED)).map(([, name = ""]) => name))

const listed = (names: ReadonlyArray<string>): string =>
  names.map((name) => `<code>${escaped(name)}</code>`).join(" ")

const isModule = (file: string): boolean => file.endsWith(".ts") && !HIDDEN.test(file)

const packageSection = Effect.fnUntraced(function* (root: string, name: string) {
  const files = yield* FileSystem.FileSystem
  const folder = `${root}/packages/${name}/src`
  const found = yield* files.readDirectory(folder, { recursive: true })
  const modules = found.filter(isModule).toSorted()
  const rows = yield* Effect.forEach(modules, (file) =>
    Effect.map(
      files.readFileString(`${folder}/${file}`),
      (code) =>
        `<tr><td><code>${name}/${file.replace(/\.ts$/, "")}</code></td><td>${listed(exportsIn(code))}</td></tr>`,
    ),
  )

  return `<h2 id="${name}">${name}</h2><table><thead><tr><th>Module</th><th>Exports</th></tr></thead><tbody>${rows.join("")}</tbody></table>`
})

const referencePage = Effect.fnUntraced(function* (root: string) {
  const files = yield* FileSystem.FileSystem
  const found = yield* files.readDirectory(`${root}/packages`)
  const names = found.filter((name) => !unshipped.includes(name)).toSorted()
  const sections = yield* Effect.forEach(names, (name) => packageSection(root, name))

  return framed(
    REFERENCE.address,
    REFERENCE.title,
    withTables(
      `<h1>Packages</h1><p>What each package exports, read from its source. Each is imported as <code>@effect-oidc/</code> and the module's name. What a package is for is under <a href="features.html">Features</a>.</p>${sections.join("")}`,
    ),
  )
})

const pageFrom = Effect.fnUntraced(function* (
  root: string,
  { address, file, title }: Source,
  examples: ReadonlyArray<string>,
) {
  const files = yield* FileSystem.FileSystem
  const text = yield* files.readFileString(`${root}/${file}`)
  const html = Bun.markdown.html(text, { headings: { ids: true } })
  const linked = yield* withLinks(file, withoutBadges(html), examples)
  const body = yield* withCode(file, linked)

  return framed(address, title, withTables(body))
})

export const build = Effect.fn("Site.build")(function* (root: string) {
  const examples = yield* examplePaths(root)
  const pages = yield* Effect.forEach(sources, (source) => pageFrom(root, source, examples))
  const sections = yield* Effect.forEach(examples, (path) => exampleSection(root, path))
  const shown = framed(
    EXAMPLES.address,
    EXAMPLES.title,
    `<h1>Examples</h1><p>The tests run the providers here, apart from the lines that listen on a port. The last file is an example of the plain image's settings.</p>${sections.join("")}`,
  )

  const reference = yield* referencePage(root)

  return [...pages, reference, shown]
})

export const write = Effect.fn("Site.write")(function* (root: string, directory: string) {
  const files = yield* FileSystem.FileSystem
  const pages = yield* build(root)
  yield* files.makeDirectory(directory, { recursive: true })
  yield* Effect.forEach(
    pages,
    ({ address, html }) => files.writeFileString(`${directory}/${address}`, html),
    { discard: true },
  )

  return pages.length
})
