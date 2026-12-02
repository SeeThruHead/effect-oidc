import { escape } from "@effect-oidc/provider/http/Html"
import { image } from "@effect-oidc/provider/pages/Shell"
import { tokens, type Theme } from "@effect-oidc/provider/pages/Theme"
import * as Forms from "../admin/Forms.ts"

const style = `
.logo { height: 1.5rem; align-self: center }
* { box-sizing: border-box }
body { margin: 0; font: 1rem/1.5 system-ui, sans-serif; background: var(--back); color: var(--text) }
header { display: flex; flex-wrap: wrap; gap: .25rem 1.25rem; align-items: baseline; padding: .75rem 1rem; background: var(--panel); border-bottom: 1px solid var(--line) }
nav { display: flex; flex-wrap: wrap; gap: .25rem 1rem }
a { color: var(--accent) }
nav a[aria-current] { color: inherit; font-weight: 600; text-decoration: none }
main { max-width: 56rem; margin: 0 auto; padding: 1.5rem 1rem }
section { margin-bottom: 1.5rem; padding: 1.25rem; background: var(--panel); border: 1px solid var(--line); border-radius: .75rem }
h1 { margin: 0 0 1rem; font-size: 1.375rem }
h2 { margin: 0 0 .75rem; font-size: 1.0625rem }
p, small { color: var(--soft) }
p { margin: 0 0 1rem }
label { display: block; margin-bottom: .875rem; font-size: .9375rem }
fieldset { margin: 0 0 .875rem; padding: .75rem 1rem; border: 1px solid var(--line); border-radius: .5rem }
fieldset label { margin-bottom: .25rem }
input:not([type=checkbox], [type=radio], [type=hidden]), textarea { display: block; width: 100%; margin-top: .25rem; padding: .5rem .625rem; font: inherit; color: inherit; background: transparent; border: 1px solid var(--line); border-radius: .5rem }
textarea, code, pre { font-family: ui-monospace, monospace; font-size: .875rem }
pre { margin: 0; overflow-x: auto }
button { padding: .5rem .875rem; font: inherit; cursor: pointer; border: 1px solid var(--line); border-radius: .5rem; background: transparent; color: inherit }
button.main { background: var(--accent); border-color: var(--accent); color: var(--panel) }
button.danger { border-color: var(--danger); color: var(--danger) }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px }
[role=alert] { color: var(--danger) }
[role=alert]:empty { display: none }
.actions { display: flex; flex-wrap: wrap; gap: .5rem }
.wide { overflow-x: auto }
table { width: 100%; border-collapse: collapse }
th, td { padding: .5rem .75rem .5rem 0; text-align: left; vertical-align: top; border-bottom: 1px solid var(--line); overflow-wrap: anywhere }
th { font-size: .8125rem; color: var(--soft) }
output { display: block; padding: .75rem; overflow-wrap: anywhere; border: 1px dashed var(--line); border-radius: .5rem; font-family: ui-monospace, monospace }
`

export type Tab = { readonly href: string; readonly text: string }

export type Frame = {
  readonly appName: string
  readonly theme: Theme
  readonly isAdmin: boolean
  readonly current: string
}

const own: ReadonlyArray<Tab> = [{ href: "/account", text: "Your account" }]

const forAdmins: ReadonlyArray<Tab> = [
  { href: "/admin/people", text: "People" },
  { href: "/admin/sign-ups", text: "Sign-ups" },
  { href: "/admin/groups", text: "Groups" },
  { href: "/admin/apps", text: "Apps" },
  { href: "/admin/apis", text: "APIs" },
  { href: "/admin/directory", text: "Directory" },
  { href: "/admin/keys", text: "Keys" },
  { href: "/admin/theme", text: "Theme" },
  { href: "/admin/audit", text: "Audit log" },
]

const tab =
  (current: string) =>
  ({ href, text }: Tab): string =>
    `<a href="${href}"${href === current ? ' aria-current="page"' : ""}>${text}</a>`

const mark = ({ logo }: Theme): string => (logo === undefined ? "" : image(logo.source, ""))

export const layout = (
  { appName, current, isAdmin, theme }: Frame,
  title: string,
  body: string,
): string => {
  const tabs = isAdmin ? [...own, ...forAdmins] : own

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escape(`${title} - ${appName}`)}</title><style>${tokens(theme)}${style}</style></head><body><header>${mark(theme)}<strong>${escape(appName)}</strong><nav aria-label="Pages">${tabs.map(tab(current)).join("")}</nav></header><main><h1>${escape(title)}</h1>${body}</main></body></html>`
}

export const section = (title: string, body: string): string =>
  `<section><h2>${escape(title)}</h2>${body}</section>`

export const problemLine = (problem: string | undefined): string =>
  `<p role="alert">${escape(problem ?? "")}</p>`

export const link = (href: string, text: string): string =>
  `<a href="${escape(href)}">${escape(text)}</a>`

export const action = (url: string, text: string, kind: "danger" | "main" | "plain" = "plain") =>
  `<form method="post" action="${escape(url)}"><button class="${kind}">${escape(text)}</button></form>`

export const form = (options: {
  readonly action: string
  readonly submit: string
  readonly problem: string | undefined
  readonly body: string
}): string =>
  `<form method="post" action="${escape(options.action)}">${options.body}${problemLine(options.problem)}<button class="main">${escape(options.submit)}</button></form>`

export const input = (fields: Forms.Fields, name: string, text: string, extra = ""): string =>
  `<label>${escape(text)}<input name="${name}" value="${escape(Forms.valueOf(fields, name))}" autocomplete="off" ${extra}></label>`

export const lines = (fields: Forms.Fields, name: string, text: string): string =>
  `<label>${escape(text)}<textarea name="${name}" rows="4" spellcheck="false">${escape(Forms.valueOf(fields, name))}</textarea></label>`

export const checkbox = (fields: Forms.Fields, name: string, text: string): string =>
  `<label><input type="checkbox" name="${name}" value="yes"${Forms.isChecked(fields, name) ? " checked" : ""}> ${escape(text)}</label>`

export type Choice = { readonly value: string; readonly text: string }

const choice =
  (kind: "checkbox" | "radio", name: string, chosen: ReadonlyArray<string>) =>
  ({ text, value }: Choice): string =>
    `<label><input type="${kind}" name="${name}" value="${escape(value)}"${chosen.includes(value) ? " checked" : ""}> ${escape(text)}</label>`

export const choices = (options: {
  readonly kind: "checkbox" | "radio"
  readonly fields: Forms.Fields
  readonly name: string
  readonly legend: string
  readonly among: ReadonlyArray<Choice>
}): string =>
  options.among.length === 0
    ? ""
    : `<fieldset><legend>${escape(options.legend)}</legend>${options.among.map(choice(options.kind, options.name, Forms.valuesOf(options.fields, options.name))).join("")}</fieldset>`

const row = (cells: ReadonlyArray<string>): string =>
  `<tr>${cells.map((cell) => `<td>${cell}</td>`).join("")}</tr>`

export const table = (
  headings: ReadonlyArray<string>,
  rows: ReadonlyArray<ReadonlyArray<string>>,
  empty: string,
): string =>
  rows.length === 0
    ? `<p>${escape(empty)}</p>`
    : `<div class="wide"><table><thead><tr>${headings.map((heading) => `<th scope="col">${escape(heading)}</th>`).join("")}</tr></thead><tbody>${rows.map(row).join("")}</tbody></table></div>`
