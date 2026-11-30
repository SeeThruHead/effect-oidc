import type { Client } from "@effect-oidc/core/Client"
import type { Scope } from "@effect-oidc/core/Ids"
import { escape } from "@effect-oidc/http/Html"
import { WebUrl } from "@effect-oidc/core/Uris"
import { leaveOnceLoaded } from "@effect-oidc/http/Scripts"
import { Context, Layer, Option, Schema } from "effect"

export type SignInView = {
  readonly client: Client
  readonly action: string
  readonly cancel: string
  readonly loginHint: string
  readonly again: string | undefined
  readonly keep: { readonly account: string; readonly action: string } | undefined
  readonly problem: string | undefined
}

export type ConsentView = {
  readonly client: Client
  readonly account: string
  readonly scopes: ReadonlyArray<Scope>
  readonly action: string
  readonly cancel: string
}

export type LogoutView = { readonly action: string }

export type LoggedOutView = {
  readonly frames: ReadonlyArray<string>
  readonly next: string | undefined
}

export type ErrorView = { readonly code: string; readonly description: string }

const decodeBranding = Schema.decodeUnknownOption(
  Schema.Struct({
    logo_uri: Schema.optionalKey(WebUrl),
    policy_uri: Schema.optionalKey(WebUrl),
    tos_uri: Schema.optionalKey(WebUrl),
  }),
)

const link = (url: string | undefined, text: string): ReadonlyArray<string> =>
  url === undefined ? [] : [`<a href="${escape(url)}" rel="noopener">${escape(text)}</a>`]

const logo = (client: Client): string =>
  Option.match(decodeBranding(client.metadata), {
    onNone: () => "",
    onSome: ({ logo_uri }) =>
      logo_uri === undefined
        ? ""
        : `<img class="logo" src="${escape(logo_uri)}" alt="${escape(client.name)}">`,
  })

const terms = (client: Client): string =>
  Option.match(decodeBranding(client.metadata), {
    onNone: () => "",
    onSome: ({ policy_uri, tos_uri }) => {
      const links = [...link(policy_uri, "Privacy policy"), ...link(tos_uri, "Terms of service")]

      return links.length === 0 ? "" : `<p class="terms">${links.join(" · ")}</p>`
    },
  })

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

const page = (title: string, body: string): string =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escape(title)}</title><style>${style}</style></head><body><main>${body}</main></body></html>`

const button = (action: string, text: string): string =>
  `<form method="post" action="${escape(action)}"><button>${escape(text)}</button></form>`

const heading = ({ again, client }: SignInView): string =>
  again === undefined
    ? `<h1>Sign in</h1><p>to continue to ${escape(client.name)}</p>`
    : `<h1>Please sign in again</h1><p>You are signed in as ${escape(again)}. ${escape(client.name)} asks you to confirm it is still you.</p>`

const signIn = (view: SignInView): string => {
  const { action, cancel, client, keep, loginHint, problem } = view

  return page(
    "Sign in",
    `${logo(client)}${heading(view)}${
      problem === undefined ? "" : `<p role="alert">${escape(problem)}</p>`
    }${
      keep === undefined ? "" : button(keep.action, `Continue as ${keep.account}`)
    }<form method="post" action="${escape(action)}"><label>Username<input name="username" autocomplete="username" required autofocus value="${escape(loginHint)}"></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button class="main" id="sign-in">Sign in</button></form>${button(cancel, "Cancel")}${terms(client)}`,
  )
}

const scopeItem = (scope: Scope): string =>
  `<li><label><input type="checkbox" name="scope" value="${escape(scope)}" checked> ${escape(scope)}</label></li>`

const consent = ({ account, action, cancel, client, scopes }: ConsentView): string =>
  page(
    "Allow access",
    `${logo(client)}<h1>Allow ${escape(client.name)}?</h1><p>It asks to use this from ${escape(account)}.</p><form method="post" action="${escape(action)}"><ul>${scopes.map(scopeItem).join("")}</ul><button class="main" id="allow">Allow</button></form>${button(cancel, "Deny")}${terms(client)}`,
  )

const logout = ({ action }: LogoutView): string =>
  page(
    "Sign out",
    `<h1>Sign out?</h1><p>This also signs you out of your other apps.</p><form method="post" action="${escape(action)}"><button class="main" id="sign-out">Sign out</button></form>`,
  )

const leave = (next: string): string =>
  `<p><a id="continue" href="${escape(next)}">Continue</a></p><script>${leaveOnceLoaded.code}</script>`

const frame = (url: string): string =>
  `<iframe src="${escape(url)}" title="Signing out" hidden></iframe>`

const loggedOut = ({ frames, next }: LoggedOutView): string =>
  page(
    "Signed out",
    `<h1>You are signed out</h1>${frames.map(frame).join("")}${
      next === undefined ? "<p>You can close this page.</p>" : leave(next)
    }`,
  )

const error = ({ code, description }: ErrorView): string =>
  page(
    "Something went wrong",
    `<h1>Something went wrong</h1><p>${escape(description)}</p><p><code>${escape(code)}</code></p>`,
  )

export class Pages extends Context.Service<
  Pages,
  {
    readonly signIn: (view: SignInView) => string
    readonly consent: (view: ConsentView) => string
    readonly logout: (view: LogoutView) => string
    readonly loggedOut: (view: LoggedOutView) => string
    readonly error: (view: ErrorView) => string
  }
>()("@effect-oidc/ui-default/Pages") {
  static readonly layer = Layer.succeed(
    Pages,
    Pages.of({ signIn, consent, logout, loggedOut, error }),
  )
}
