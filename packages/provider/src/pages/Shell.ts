import { escape } from "../http/Html.ts"
import { backdrop, placement, tokens, type FooterLink, type Theme } from "./Theme.ts"
import { chosen, english, type Speech } from "./Words.ts"

const style = `
* { box-sizing: border-box }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 1rem; font: 1rem/1.5 var(--font); background: var(--back); color: var(--text) }
main { width: 100%; max-width: 24rem; padding: calc(2rem * var(--space)); background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius) }
h1 { margin: 0 0 .25rem; font-size: 1.25rem }
p { margin: 0 0 calc(1.25rem * var(--space)); color: var(--soft) }
label { display: block; margin-bottom: calc(1rem * var(--space)); font-size: .875rem }
input:not([type=checkbox]) { display: block; width: 100%; margin-top: .25rem; padding: .625rem; font: inherit; color: inherit; background: transparent; border: 1px solid var(--line); border-radius: calc(var(--radius) * .67) }
button { width: 100%; padding: .625rem; margin-bottom: .5rem; font: inherit; cursor: pointer; border: 1px solid var(--line); border-radius: calc(var(--radius) * .67); background: transparent; color: inherit }
button.main { background: var(--accent); border-color: var(--accent); color: var(--panel) }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px }
[role=alert] { color: var(--danger) }
.logo { display: block; max-width: 6rem; max-height: 4rem; margin-bottom: 1rem }
.terms { margin: 1rem 0 0; font-size: .875rem }
.terms a, footer a { color: inherit }
footer { margin-top: 1rem; font-size: .875rem; color: var(--soft); text-align: center }
ul { list-style: none; margin: 0 0 calc(1.25rem * var(--space)); padding: 0 }
`

export type Sheet = { readonly title: string; readonly body: string }

export const sheet = (title: string, body: string): Sheet => ({ title, body })

export const image = (source: string, text: string): string =>
  `<img class="logo" src="${escape(source)}" alt="${escape(text)}">`

const ownLogo = ({ logo }: Theme): string =>
  logo === undefined ? "" : image(logo.source, logo.text)

const footerLink = ({ href, text }: FooterLink): string =>
  `<a href="${escape(href)}" rel="noopener">${escape(text)}</a>`

const footer = ({ links = [] }: Theme): string =>
  links.length === 0 ? "" : `<footer>${links.map(footerLink).join(" · ")}</footer>`

const stylesheet = ({ stylesheet: href }: Theme): string =>
  href === undefined ? "" : `<link rel="stylesheet" href="${escape(href)}">`

export const speechOf = (theme: Theme, asked: ReadonlyArray<string> = []): Speech =>
  chosen(
    theme.languages ?? {},
    { lang: theme.lang ?? "en", words: { ...english, ...theme.words } },
    asked,
  )

export const render =
  (theme: Theme, lang = speechOf(theme).lang) =>
  ({ body, title }: Sheet): string =>
    `<!doctype html><html lang="${escape(lang)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escape(title)}</title><style>${tokens(theme)}${style}${backdrop(theme)}${placement(theme)}</style>${stylesheet(theme)}</head><body><main>${ownLogo(theme)}${body}</main>${footer(theme)}</body></html>`

export const button = (action: string, text: string): string =>
  `<form method="post" action="${escape(action)}"><button>${escape(text)}</button></form>`
