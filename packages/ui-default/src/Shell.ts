import { escape } from "@effect-oidc/http/Html"

const style = `
:root { color-scheme: light dark; --accent: #3056d3; --back: #f4f5f7; --panel: #fff; --text: #16181d; --soft: #5b6270; --line: #d5d9e0 }
@media (prefers-color-scheme: dark) { :root { --accent: #8aa5ff; --back: #14161a; --panel: #1d2026; --text: #eceef2; --soft: #a3aab8; --line: #363b45 } }
* { box-sizing: border-box }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 1rem; font: 1rem/1.5 system-ui, sans-serif; background: var(--back); color: var(--text) }
main { width: 100%; max-width: 24rem; padding: 2rem; background: var(--panel); border: 1px solid var(--line); border-radius: .75rem }
h1 { margin: 0 0 .25rem; font-size: 1.25rem }
p { margin: 0 0 1.25rem; color: var(--soft) }
label { display: block; margin-bottom: 1rem; font-size: .875rem }
input:not([type=checkbox]) { display: block; width: 100%; margin-top: .25rem; padding: .625rem; font: inherit; color: inherit; background: transparent; border: 1px solid var(--line); border-radius: .5rem }
button { width: 100%; padding: .625rem; margin-bottom: .5rem; font: inherit; cursor: pointer; border: 1px solid var(--line); border-radius: .5rem; background: transparent; color: inherit }
button.main { background: var(--accent); border-color: var(--accent); color: var(--panel) }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px }
[role=alert] { color: light-dark(#b3261e, #ff9a92) }
.logo { display: block; max-width: 6rem; max-height: 4rem; margin-bottom: 1rem }
.terms { margin: 1rem 0 0; font-size: .875rem }
.terms a { color: inherit }
ul { list-style: none; margin: 0 0 1.25rem; padding: 0 }
`

export const page = (title: string, body: string): string =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escape(title)}</title><style>${style}</style></head><body><main>${body}</main></body></html>`

export const button = (action: string, text: string): string =>
  `<form method="post" action="${escape(action)}"><button>${escape(text)}</button></form>`
