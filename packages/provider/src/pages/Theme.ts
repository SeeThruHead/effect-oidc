import { Schema } from "effect"

const HEX = /^#[0-9a-f]{6}$/i

const READABLE = 4.5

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

const accentOn = (panel: string) =>
  Schema.String.check(
    Schema.isPattern(HEX),
    Schema.makeFilter((color: string) => contrast(color, panel) >= READABLE, {
      expected: `a colour that can be read on ${panel}`,
    }),
  )

export const LightAccent = accentOn(PANEL.light).pipe(Schema.brand("LightAccent"))
export type LightAccent = typeof LightAccent.Type

export const DarkAccent = accentOn(PANEL.dark).pipe(Schema.brand("DarkAccent"))
export type DarkAccent = typeof DarkAccent.Type

export const ImageSource = Schema.String.check(
  Schema.isPattern(/^(?:https:\/|\/[\w~-])[\w./%~-]*$/),
).pipe(Schema.brand("ImageSource"))
export type ImageSource = typeof ImageSource.Type

export type Theme = {
  readonly accent: { readonly light: LightAccent; readonly dark: DarkAccent }
  readonly logo?: { readonly source: ImageSource; readonly text: string }
  readonly background?: ImageSource
}

export const defaultTheme: Theme = {
  accent: { light: LightAccent.make("#3056d3"), dark: DarkAccent.make("#8aa5ff") },
}

export const tokens = ({ accent }: Theme): string => `
:root { color-scheme: light dark; --accent: ${accent.light}; --back: #f4f5f7; --panel: ${PANEL.light}; --text: #16181d; --soft: #5b6270; --line: #d5d9e0; --danger: #b3261e }
@media (prefers-color-scheme: dark) { :root { --accent: ${accent.dark}; --back: #14161a; --panel: ${PANEL.dark}; --text: #eceef2; --soft: #a3aab8; --line: #363b45; --danger: #ff9a92 } }
`

export const backdrop = ({ background }: Theme): string =>
  background === undefined ? "" : `body { background: center / cover fixed url("${background}") }`
