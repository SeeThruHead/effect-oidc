import {
  DarkAccent,
  ImageSource,
  LightAccent,
  defaultTheme,
  palettes,
  type Theme,
} from "@effect-oidc/provider/pages/Theme"
import { Config, Effect, FileSystem, Option } from "effect"
import { readThemes } from "./ThemeSettings.ts"
import { SettingsInvalid } from "./SettingsInvalid.ts"

const MAXIMUM_BYTES = 2 * 1024 * 1024

const LOGO = ImageSource.make("/branding/logo")

const BACKGROUND = ImageSource.make("/branding/background")

const types: Readonly<Record<string, string>> = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  webp: "image/webp",
  svg: "image/svg+xml",
}

export type Picture = {
  readonly path: "/branding/background" | "/branding/logo" | "/branding/theme.css"
  readonly type: string
  readonly bytes: Uint8Array
}

export type Branding = {
  readonly theme: Theme
  readonly apps: Readonly<Record<string, Theme>>
  readonly pictures: ReadonlyArray<Picture>
}

const extensionOf = (file: string): string => file.slice(file.lastIndexOf(".") + 1).toLowerCase()

const readPicture = Effect.fnUntraced(function* (setting: string, path: Picture["path"]) {
  const files = yield* FileSystem.FileSystem
  const file = yield* Config.option(Config.NonEmptyString(setting))
  if (Option.isNone(file)) return Option.none<Picture>()

  const type = types[extensionOf(file.value)]
  if (type === undefined)
    return yield* new SettingsInvalid({ setting, cause: "it must be png, jpg, webp or svg" })

  const bytes = yield* files
    .readFile(file.value)
    .pipe(Effect.mapError((cause) => new SettingsInvalid({ setting, cause })))
  if (bytes.length > MAXIMUM_BYTES)
    return yield* new SettingsInvalid({ setting, cause: "it must be 2 MB or smaller" })

  return Option.some<Picture>({ path, type, bytes })
})

export const readBranding = Effect.fn("BrandingSettings.read")(function* (appName: string) {
  const logo = yield* readPicture("OIDC_LOGO_FILE", "/branding/logo")
  const background = yield* readPicture("OIDC_BACKGROUND_FILE", "/branding/background")
  const light = yield* Config.schema(LightAccent, "OIDC_ACCENT").pipe(
    Config.withDefault(LightAccent.make(defaultTheme.palette.light.accent)),
  )
  const dark = yield* Config.schema(DarkAccent, "OIDC_ACCENT_DARK").pipe(
    Config.withDefault(DarkAccent.make(defaultTheme.palette.dark.accent)),
  )
  const base: Theme = {
    palette: palettes(light, dark),
    ...(Option.isSome(logo) ? { logo: { source: LOGO, text: appName } } : {}),
    ...(Option.isSome(background) ? { background: BACKGROUND } : {}),
  }
  const { apps, stylesheet, theme } = yield* readThemes(base)
  const css = Option.map(stylesheet, (bytes): Picture => ({
    path: "/branding/theme.css",
    type: "text/css",
    bytes,
  }))
  const branding: Branding = {
    theme,
    apps,
    pictures: [...Option.toArray(logo), ...Option.toArray(background), ...Option.toArray(css)],
  }

  return branding
})
