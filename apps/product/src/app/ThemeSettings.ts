import { FooterLink, OwnFile, Palette, Shape, type Theme } from "@effect-oidc/provider/pages/Theme"
import { Language, SomeWords } from "@effect-oidc/provider/pages/Words"
import { Config, Effect, FileSystem, Option, Record, Schema } from "effect"
import { SettingsInvalid } from "./SettingsInvalid.ts"

const SETTING = "OIDC_THEME_DIR"

const MAXIMUM_STYLESHEET = 200_000

export const STYLESHEET = OwnFile.make("/branding/theme.css")

const Hex = Schema.String.check(Schema.isPattern(/^#[0-9a-f]{6}$/i))

const Colours = Schema.Struct({
  back: Schema.optionalKey(Hex),
  panel: Schema.optionalKey(Hex),
  text: Schema.optionalKey(Hex),
  soft: Schema.optionalKey(Hex),
  line: Schema.optionalKey(Hex),
  accent: Schema.optionalKey(Hex),
  danger: Schema.optionalKey(Hex),
})

const ForApp = Schema.Struct({
  light: Schema.optionalKey(Colours),
  dark: Schema.optionalKey(Colours),
  words: Schema.optionalKey(SomeWords),
  links: Schema.optionalKey(Schema.Array(FooterLink)),
})
type ForApp = typeof ForApp.Type

const ThemeFile = Schema.Struct({
  ...ForApp.fields,
  shape: Schema.optionalKey(Shape),
  lang: Schema.optionalKey(Language),
  languages: Schema.optionalKey(Schema.Record(Language, SomeWords)),
  apps: Schema.optionalKey(Schema.Record(Schema.String, ForApp)),
})

const decodeFile = Schema.decodeUnknownEffect(Schema.fromJsonString(ThemeFile))

const decodePalette = Schema.decodeUnknownEffect(Palette)

export type Themes = {
  readonly theme: Theme
  readonly apps: Readonly<Record<string, Theme>>
  readonly stylesheet: Option.Option<Uint8Array>
}

const unthemed = (theme: Theme): Themes => ({ theme, apps: {}, stylesheet: Option.none() })

const refuse = (cause: Readonly<Record<"_tag", string>>) =>
  new SettingsInvalid({ setting: SETTING, cause })

const applied = Effect.fnUntraced(function* (base: Theme, file: ForApp) {
  const light = yield* decodePalette({ ...base.palette.light, ...file.light })
  const dark = yield* decodePalette({ ...base.palette.dark, ...file.dark })
  const theme: Theme = {
    ...base,
    palette: { light, dark },
    ...(file.words ? { words: { ...base.words, ...file.words } } : {}),
    ...(file.links ? { links: file.links } : {}),
  }

  return theme
}, Effect.mapError(refuse))

const readOptional = Effect.fnUntraced(function* (path: string) {
  const files = yield* FileSystem.FileSystem
  const isThere = yield* files.exists(path)
  if (!isThere) return Option.none<Uint8Array>()
  const bytes = yield* files.readFile(path)

  return Option.some(bytes)
}, Effect.mapError(refuse))

export const readThemes = Effect.fnUntraced(function* (base: Theme) {
  const directory = yield* Config.option(Config.NonEmptyString(SETTING))
  if (Option.isNone(directory)) return unthemed(base)

  const json = yield* readOptional(`${directory.value}/theme.json`)
  const stylesheet = yield* readOptional(`${directory.value}/theme.css`)
  if (Option.exists(stylesheet, (bytes) => bytes.length > MAXIMUM_STYLESHEET))
    return yield* new SettingsInvalid({
      setting: SETTING,
      cause: "theme.css must be 200 KB or smaller",
    })
  const text = Option.getOrElse(
    Option.map(json, (bytes) => new TextDecoder().decode(bytes)),
    () => "{}",
  )
  const file = yield* Effect.mapError(decodeFile(text), refuse)
  const own = yield* applied(base, file)
  const theme: Theme = {
    ...own,
    ...(file.shape ? { shape: file.shape } : {}),
    ...(file.lang ? { lang: file.lang } : {}),
    ...(file.languages ? { languages: file.languages } : {}),
    ...(Option.isSome(stylesheet) ? { stylesheet: STYLESHEET } : {}),
  }
  const apps = yield* Effect.forEach(Record.toEntries(file.apps ?? {}), ([app, forApp]) =>
    Effect.map(applied(theme, forApp), (themed) => [app, themed] as const),
  )

  const themes: Themes = { theme, apps: Object.fromEntries(apps), stylesheet }

  return themes
})
