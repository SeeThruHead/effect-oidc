import { defaultTheme } from "@effect-oidc/provider/pages/Theme"
import { BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { ConfigProvider, Effect, FileSystem } from "effect"
import { readBranding } from "../src/app/BrandingSettings.ts"

const read = (values: Readonly<Record<string, string>>) =>
  Effect.provide(readBranding("Our ID"), ConfigProvider.layer(ConfigProvider.fromUnknown(values)))

const fileNamed = Effect.fnUntraced(function* (name: string, size = 3) {
  const files = yield* FileSystem.FileSystem
  const directory = yield* files.makeTempDirectoryScoped()
  const path = `${directory}/${name}`
  yield* files.writeFile(path, new Uint8Array(size))

  return path
})

layer(BunServices.layer)("branding", (it) => {
  it.effect("is the default theme and no pictures when nothing is set", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* read({}), { theme: defaultTheme, apps: {}, pictures: [] })
    }),
  )

  it.effect("takes colours and pictures", () =>
    Effect.gen(function* () {
      const logo = yield* fileNamed("logo.SVG")
      const background = yield* fileNamed("back.jpg")
      const { pictures, theme } = yield* read({
        OIDC_ACCENT: "#aa0000",
        OIDC_ACCENT_DARK: "#ffaaaa",
        OIDC_LOGO_FILE: logo,
        OIDC_BACKGROUND_FILE: background,
      })

      assert.deepStrictEqual(
        pictures.map(({ bytes, path, type }) => [path, type, bytes.length]),
        [
          ["/branding/logo", "image/svg+xml", 3],
          ["/branding/background", "image/jpeg", 3],
        ],
      )
      assert.deepStrictEqual(
        [theme.palette.light.accent, theme.palette.dark.accent, theme.logo?.text, theme.background],
        ["#aa0000", "#ffaaaa", "Our ID", "/branding/background"],
      )
    }),
  )

  it.effect("refuses a faint accent, and a file that is missing, too large or no picture", () =>
    Effect.gen(function* () {
      const large = yield* fileNamed("logo.png", 3 * 1024 * 1024)
      const page = yield* fileNamed("logo.html")
      const faint = yield* Effect.flip(read({ OIDC_ACCENT: "#ffff00" }))
      const refused = yield* Effect.forEach([large, page, "/nowhere/logo.png"], (file) =>
        Effect.flip(read({ OIDC_LOGO_FILE: file })),
      )

      assert.strictEqual(faint._tag, "ConfigError")
      assert.deepStrictEqual(
        refused.map(({ _tag }) => _tag),
        ["SettingsInvalid", "SettingsInvalid", "SettingsInvalid"],
      )
    }),
  )
})
