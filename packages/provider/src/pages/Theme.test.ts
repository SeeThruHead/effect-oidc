import { Pages, heading } from "./Pages.ts"
import { render } from "./Shell.ts"
import { clientWith } from "../testing/Samples.ts"
import {
  DarkAccent,
  ImageSource,
  LightAccent,
  OwnFile,
  Palette,
  contrast,
  defaultTheme,
  palettes,
  type Theme,
} from "./Theme.ts"
import { Language } from "./Words.ts"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"

const isLight = Schema.is(LightAccent)

const isDark = Schema.is(DarkAccent)

const isSource = Schema.is(ImageSource)

const error = { code: "gone", description: "It is gone" }

describe("a theme", () => {
  it("measures contrast as WCAG does", () => {
    assert.closeTo(contrast("#000000", "#ffffff"), 21, 0.001)
    assert.closeTo(contrast("#ffffff", "#777777"), 4.478, 0.001)
    assert.closeTo(contrast("#000000", "#0a0a0a"), 1.0607, 0.001)
    assert.strictEqual(contrast("#123456", "#123456"), 1)
  })

  it("takes only accents that can be read on their panel", () => {
    assert.deepStrictEqual(
      ["#3056d3", "#3056d3x", "x#3056d3", "#FF0000", "#ffff00", "red", "#fff"].map(isLight),
      [true, false, false, false, false, false, false],
    )
    assert.deepStrictEqual(["#8aa5ff", "#ffff00", "#000080"].map(isDark), [true, true, false])
  })

  it.each([
    ["/branding/logo", true],
    ["https://cdn.example/a/logo.png", true],
    ["//elsewhere.example/logo.png", false],
    ["http://cdn.example/logo.png", false],
    ["javascript:alert(1)", false],
    ['/x") } body { display: none', false],
    ["/a'b", false],
  ])("takes %s as a picture: %s", (source, isAllowed) => {
    assert.strictEqual(isSource(source), isAllowed)
  })

  it("shows its colours, logo and background on every page, and nothing by default", () => {
    const pages = Pages.themed({
      palette: palettes(LightAccent.make("#aa0000"), DarkAccent.make("#ffaaaa")),
      logo: { source: ImageSource.make("/branding/logo"), text: "Us & ours" },
      background: ImageSource.make("/branding/background"),
    })
    const shown = [pages.error(error), pages.logout({ action: "/a" }), pages.deviceDone("late")]
    const plain = Pages.themed(defaultTheme).error(error)

    assert.isTrue(shown.every((page) => page.includes("--accent: #aa0000")))
    assert.isTrue(shown.every((page) => page.includes("--accent: #ffaaaa")))
    assert.isTrue(shown.every((page) => page.includes('src="/branding/logo" alt="Us &#38; ours"')))
    assert.isTrue(shown.every((page) => page.includes('url("/branding/background")')))
    assert.notInclude(plain, "<img")
    assert.notInclude(plain, "url(")
  })

  it("takes only a palette whose words, links, buttons and errors can be read, and lines seen", () => {
    const fine = { ...defaultTheme.palette.light }
    const isPalette = Schema.is(Palette)

    assert.deepStrictEqual(
      [
        fine,
        { ...fine, text: "#cccccc" },
        { ...fine, soft: "#dddddd" },
        { ...fine, accent: "#ffff00" },
        { ...fine, danger: "#ffcccc" },
        { ...fine, line: "#f0f0f0" },
        { ...fine, back: "#16181d" },
        { ...fine, panel: "red" },
      ].map(isPalette),
      [true, false, false, false, false, false, false, false],
    )
  })

  it.each([
    ["/branding/theme.css", true],
    ["https://cdn.example/theme.css", false],
    ["//cdn.example/theme.css", false],
  ])("takes %s as its own stylesheet: %s", (source, isAllowed) => {
    assert.strictEqual(Schema.is(OwnFile)(source), isAllowed)
  })
})

const everyPage = (theme: Theme, locales: ReadonlyArray<string> = []) => {
  const pages = Pages.themed(theme)
  const client = clientWith({ name: "<App>" })

  return [
    pages.signIn({
      client,
      action: "/a",
      cancel: "/c",
      loginHint: "",
      again: undefined,
      keep: undefined,
      problem: undefined,
      locales,
    }),
    pages.signIn({
      client,
      action: "/a",
      cancel: "/c",
      loginHint: "",
      again: "ada",
      keep: { account: "ada", action: "/k" },
      problem: "no",
      locales,
    }),
    pages.consent({
      client,
      account: "ada",
      scopes: [],
      details: ["Pay 5"],
      action: "/a",
      cancel: "/c",
      locales,
    }),
    pages.device({ action: "/a", code: "", problem: "" }),
    ...(["allowed", "denied", "late"] as const).flatMap((result) => [
      pages.deviceDone(result),
      pages.approvalDone(result),
    ]),
    pages.logout({ action: "/a" }),
    pages.loggedOut({ frames: ["https://app.example/out"], next: undefined }),
    pages.loggedOut({ frames: [], next: "https://app.example/" }),
    pages.error(error),
  ]
}

const french = {
  signIn: "Se connecter",
  toContinueTo: "pour aller vers {app}",
  allowTitle: "Autoriser {app} ?",
  signOut: "Se déconnecter",
  somethingWrong: "Une erreur est survenue",
}

const themed: Theme = {
  palette: palettes(LightAccent.make("#7a1f5c"), DarkAccent.make("#ffb3e1")),
  shape: { font: "Georgia, serif", radius: 0, spacing: 1.25, layout: "start" },
  links: [{ text: "Help & support", href: ImageSource.make("https://help.example/") }],
  stylesheet: OwnFile.make("/branding/theme.css"),
  words: { cancel: "Never mind" },
  languages: { fr: french },
}

const hasWholeTheme = (page: string): boolean => {
  if (!page.includes("--accent: #7a1f5c")) return false
  if (!page.includes("--font: Georgia, serif; --radius: 0rem; --space: 1.25")) return false
  if (!page.includes("place-items: start center")) return false
  if (!page.includes('<link rel="stylesheet" href="/branding/theme.css">')) return false

  return page.includes('<a href="https://help.example/" rel="noopener">Help &#38; support</a>')
}

describe("a gallery of every page", () => {
  it("shows the whole theme on each, and the default on none", () => {
    const shown = everyPage(themed)
    const plain = everyPage(defaultTheme)

    assert.isTrue(shown.every(hasWholeTheme))
    assert.isTrue(plain.every((page) => !page.includes("<footer>") && !page.includes("<link ")))
    assert.include(shown[0], "Never mind")
  })

  it("speaks the language the app asked for, where it has it, and escapes what it says", () => {
    const [signIn = "", again = "", consent = ""] = everyPage(themed, ["fr-CA", "en"])
    const [english = ""] = everyPage(themed, ["de"])

    assert.include(signIn, '<html lang="fr">')
    assert.include(signIn, "<h1>Se connecter</h1><p>pour aller vers &#60;App&#62;</p>")
    assert.include(again, "&#60;App&#62; asks you to confirm")
    assert.include(consent, "Autoriser &#60;App&#62; ?")
    assert.include(english, '<html lang="en">')
    assert.include(english, "to continue to &#60;App&#62;")
    assert.notInclude(everyPage(themed, ["fr"]).join(""), "<App>")
  })

  it("has a heading and a shell the product's own pages can use, in the default words", () => {
    const view = {
      client: clientWith({ name: "App" }),
      action: "/a",
      cancel: "/c",
      loginHint: "",
      again: undefined,
      keep: undefined,
      problem: undefined,
    }

    assert.strictEqual(heading(view), "<h1>Sign in</h1><p>to continue to App</p>")
    assert.include(render(themed)({ title: "T", body: "B" }), '<html lang="en">')
  })

  it("takes a language and words of its own as the default", () => {
    const [page = ""] = everyPage({ ...defaultTheme, lang: Language.make("fr"), words: french })

    assert.include(page, '<html lang="fr">')
    assert.include(page, "Se connecter")
  })
})
