import { Schema } from "effect"
import { Language, SomeWords } from "./Words.ts"

const HEX = /^#[0-9a-f]{6}$/i

const READABLE = 4.5

const SEEN = 3

const PANEL = { light: "#ffffff", dark: "#1d2026" }

const linear = (channel: number): number =>
  channel <= 0.040_45 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4

const channelAt = (color: string, start: number): number =>
  linear(Number.parseInt(color.slice(start, start + 2), 16) / 255)

const luminance = (color: string): number =>
  0.2126 * channelAt(color, 1) + 0.7152 * channelAt(color, 3) + 0.0722 * channelAt(color, 5)

export const contrast = (one: string, other: string): number => {
  const pair = [luminance(one), luminance(other)]

  return (Math.max(...pair) + 0.05) / (Math.min(...pair) + 0.05)
}

const Hex = Schema.String.check(Schema.isPattern(HEX))

const accentOn = (panel: string) =>
  Hex.check(
    Schema.makeFilter((color: string) => contrast(color, panel) >= READABLE, {
      expected: `a colour that can be read on ${panel}`,
    }),
  )

export const LightAccent = accentOn(PANEL.light).pipe(Schema.brand("LightAccent"))
export type LightAccent = typeof LightAccent.Type

export const DarkAccent = accentOn(PANEL.dark).pipe(Schema.brand("DarkAccent"))
export type DarkAccent = typeof DarkAccent.Type

type Colours = {
  readonly back: string
  readonly panel: string
  readonly text: string
  readonly soft: string
  readonly line: string
  readonly accent: string
  readonly danger: string
}

const isReadable = ({ accent, back, danger, line, panel, soft, text }: Colours): boolean => {
  if (![text, soft, accent, danger].every((each) => contrast(each, panel) >= READABLE)) return false
  if (contrast(text, back) < READABLE) return false

  return contrast(line, panel) >= SEEN
}

export const Palette = Schema.Struct({
  back: Hex,
  panel: Hex,
  text: Hex,
  soft: Hex,
  line: Hex,
  accent: Hex,
  danger: Hex,
}).pipe(
  Schema.check(
    Schema.makeFilter(isReadable, {
      expected:
        "text, links, buttons and errors that can be read on the panel, and lines that can be seen",
    }),
  ),
  Schema.brand("Palette"),
)
export type Palette = typeof Palette.Type

export const ImageSource = Schema.String.check(
  Schema.isPattern(/^(?:https:\/|\/[\w~-])[\w./%~-]*$/),
).pipe(Schema.brand("ImageSource"))
export type ImageSource = typeof ImageSource.Type

export const OwnFile = Schema.String.check(Schema.isPattern(/^\/[\w~-][\w./%~-]*$/)).pipe(
  Schema.brand("OwnFile"),
)
export type OwnFile = typeof OwnFile.Type

export const Shape = Schema.Struct({
  font: Schema.optionalKey(Schema.String.check(Schema.isPattern(/^[\w ,"'-]{1,120}$/))),
  radius: Schema.optionalKey(Schema.Finite.check(Schema.isBetween({ minimum: 0, maximum: 2 }))),
  spacing: Schema.optionalKey(
    Schema.Finite.check(Schema.isBetween({ minimum: 0.75, maximum: 1.5 })),
  ),
  layout: Schema.optionalKey(Schema.Literals(["center", "start"])),
})
export type Shape = typeof Shape.Type

export const FooterLink = Schema.Struct({
  text: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(60)),
  href: ImageSource,
})
export type FooterLink = typeof FooterLink.Type

export type Theme = {
  readonly palette: { readonly light: Palette; readonly dark: Palette }
  readonly shape?: Shape
  readonly logo?: { readonly source: ImageSource; readonly text: string }
  readonly background?: ImageSource
  readonly links?: ReadonlyArray<FooterLink>
  readonly stylesheet?: OwnFile
  readonly lang?: Language
  readonly words?: SomeWords
  readonly languages?: Readonly<Record<string, SomeWords>>
}

const lightColours: Colours = {
  back: "#f4f5f7",
  panel: PANEL.light,
  text: "#16181d",
  soft: "#5b6270",
  line: "#8a909c",
  accent: "#3056d3",
  danger: "#b3261e",
}

const darkColours: Colours = {
  back: "#14161a",
  panel: PANEL.dark,
  text: "#eceef2",
  soft: "#a3aab8",
  line: "#6b7280",
  accent: "#8aa5ff",
  danger: "#ff9a92",
}

export const palettes = (light: LightAccent, dark: DarkAccent): Theme["palette"] => ({
  light: Palette.make({ ...lightColours, accent: light }),
  dark: Palette.make({ ...darkColours, accent: dark }),
})

export const defaultTheme: Theme = {
  palette: palettes(LightAccent.make(lightColours.accent), DarkAccent.make(darkColours.accent)),
}

const colours = (palette: Palette): string =>
  `--accent: ${palette.accent}; --back: ${palette.back}; --panel: ${palette.panel}; --text: ${palette.text}; --soft: ${palette.soft}; --line: ${palette.line}; --danger: ${palette.danger}`

const shaped = ({ font, radius = 0.75, spacing = 1 }: Shape): string =>
  `--font: ${font ?? "system-ui, sans-serif"}; --radius: ${radius}rem; --space: ${spacing}`

export const tokens = ({ palette, shape = {} }: Theme): string => `
:root { color-scheme: light dark; ${colours(palette.light)}; ${shaped(shape)} }
@media (prefers-color-scheme: dark) { :root { ${colours(palette.dark)} } }
`

export const backdrop = ({ background }: Theme): string =>
  background === undefined ? "" : `body { background: center / cover fixed url("${background}") }`

export const placement = ({ shape }: Theme): string =>
  shape?.layout === "start" ? "body { place-items: start center; padding-top: 10vh }" : ""
