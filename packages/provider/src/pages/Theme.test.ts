import { Pages } from "./Pages.ts"
import { DarkAccent, ImageSource, LightAccent, contrast, defaultTheme } from "./Theme.ts"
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
      accent: { light: LightAccent.make("#aa0000"), dark: DarkAccent.make("#ffaaaa") },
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
})
