import type { Client } from "../client/Client.ts"
import type { Scope } from "../identifier/Ids.ts"
import { escape } from "../http/Html.ts"
import { closedPage, type PagePolicy } from "../http/Replies.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { leaveOnceLoaded } from "../internal/Scripts.ts"
import { Context, Layer, Option, Schema, flow } from "effect"
import { button, image, render, sheet, type Sheet } from "./Shell.ts"
import { defaultTheme, type Theme } from "./Theme.ts"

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
  readonly details: ReadonlyArray<string>
  readonly action: string
  readonly cancel: string
}

export type DeviceView = {
  readonly action: string
  readonly code: string
  readonly problem: string
}

export type DeviceResult = "allowed" | "denied" | "late"

export type LogoutView = { readonly action: string }

export type LoggedOutView = {
  readonly frames: ReadonlyArray<string>
  readonly next: string | undefined
}

export type ErrorView = {
  readonly code: string
  readonly description: string
  readonly title?: string
  readonly next?: string
}

const decodeBranding = Schema.decodeUnknownOption(
  Schema.Struct({
    logo_uri: Schema.optionalKey(WebUrl),
    logo_dark_uri: Schema.optionalKey(WebUrl),
    policy_uri: Schema.optionalKey(WebUrl),
    tos_uri: Schema.optionalKey(WebUrl),
  }),
)

const link = (url: string | undefined, text: string): ReadonlyArray<string> =>
  url === undefined ? [] : [`<a href="${escape(url)}" rel="noopener">${escape(text)}</a>`]

const picture = (light: string, dark: string | undefined): string =>
  dark === undefined
    ? light
    : `<picture><source media="(prefers-color-scheme: dark)" srcset="${escape(dark)}">${light}</picture>`

export const logo = (client: Client): string =>
  Option.match(decodeBranding(client.metadata), {
    onNone: () => "",
    onSome: ({ logo_dark_uri, logo_uri }) =>
      logo_uri === undefined ? "" : picture(image(logo_uri, client.name), logo_dark_uri),
  })

export const terms = (client: Client): string =>
  Option.match(decodeBranding(client.metadata), {
    onNone: () => "",
    onSome: ({ policy_uri, tos_uri }) => {
      const links = [...link(policy_uri, "Privacy policy"), ...link(tos_uri, "Terms of service")]

      return links.length === 0 ? "" : `<p class="terms">${links.join(" · ")}</p>`
    },
  })

export const heading = ({ again, client }: SignInView): string =>
  again === undefined
    ? `<h1>Sign in</h1><p>to continue to ${escape(client.name)}</p>`
    : `<h1>Please sign in again</h1><p>You are signed in as ${escape(again)}. ${escape(client.name)} asks you to confirm it is still you.</p>`

const signIn = (view: SignInView): Sheet => {
  const { action, cancel, client, keep, loginHint, problem } = view

  return sheet(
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

const detailList = (details: ReadonlyArray<string>): string =>
  details.length === 0
    ? ""
    : `<p>It also asks for this:</p><ul id="details">${details.map((each) => `<li>${escape(each)}</li>`).join("")}</ul>`

const consent = ({ account, action, cancel, client, details, scopes }: ConsentView): Sheet =>
  sheet(
    "Allow access",
    `${logo(client)}<h1>Allow ${escape(client.name)}?</h1><p>It asks to use this from ${escape(account)}.</p><form method="post" action="${escape(action)}"><ul>${scopes.map(scopeItem).join("")}</ul>${detailList(details)}<button class="main" id="allow">Allow</button></form>${button(cancel, "Deny")}${terms(client)}`,
  )

const device = ({ action, code, problem }: DeviceView): Sheet =>
  sheet(
    "Connect a device",
    `<h1>Connect a device</h1><p>Enter the code your device shows. Only go on if you are holding that device.</p><form method="post" action="${escape(action)}"><label>Code<input name="user_code" required autocomplete="off" autocapitalize="characters" spellcheck="false" value="${escape(code)}"></label><p role="alert">${escape(problem)}</p><button class="main" id="connect">Continue</button></form>`,
  )

const deviceTexts: { readonly [R in DeviceResult]: readonly [string, string] } = {
  allowed: ["Your device is connected", "You can go back to it."],
  denied: ["Your device was not connected", "You can close this page."],
  late: ["That took too long", "Start again on your device."],
}

const deviceDone = (result: DeviceResult): Sheet => {
  const [title, text] = deviceTexts[result]

  return sheet(title, `<h1>${title}</h1><p>${text}</p>`)
}

const approvalTexts: { readonly [R in DeviceResult]: readonly [string, string] } = {
  allowed: ["You allowed it", "You can go back to the app."],
  denied: ["You did not allow it", "You can close this page."],
  late: ["That took too long", "Start again in the app."],
}

const approvalDone = (result: DeviceResult): Sheet => {
  const [title, text] = approvalTexts[result]

  return sheet(title, `<h1>${title}</h1><p>${text}</p>`)
}

const logout = ({ action }: LogoutView): Sheet =>
  sheet(
    "Sign out",
    `<h1>Sign out?</h1><p>This also signs you out of your other apps.</p><form method="post" action="${escape(action)}"><button class="main" id="sign-out">Sign out</button></form>`,
  )

const leave = (next: string): string =>
  `<p><a id="continue" href="${escape(next)}">Continue</a></p><script>${leaveOnceLoaded.code}</script>`

const frame = (url: string): string =>
  `<iframe src="${escape(url)}" title="Signing out" hidden></iframe>`

const loggedOut = ({ frames, next }: LoggedOutView): Sheet =>
  sheet(
    "Signed out",
    `<h1>You are signed out</h1>${frames.map(frame).join("")}${
      next === undefined ? "<p>You can close this page.</p>" : leave(next)
    }`,
  )

const onward = (next: string | undefined): string =>
  next === undefined ? "" : `<p><a href="${escape(next)}">Go on</a></p>`

const error = ({ code, description, next, title = "Something went wrong" }: ErrorView): Sheet =>
  sheet(
    title,
    `<h1>${escape(title)}</h1><p>${escape(description)}</p>${onward(next)}<p><code>${escape(code)}</code></p>`,
  )

export class Pages extends Context.Service<
  Pages,
  {
    readonly signIn: (view: SignInView) => string
    readonly policy: PagePolicy
    readonly consent: (view: ConsentView) => string
    readonly device: (view: DeviceView) => string
    readonly deviceDone: (result: DeviceResult) => string
    readonly approvalDone: (result: DeviceResult) => string
    readonly logout: (view: LogoutView) => string
    readonly loggedOut: (view: LoggedOutView) => string
    readonly error: (view: ErrorView) => string
  }
>()("@effect-oidc/provider/pages/Pages") {
  static readonly themed = (theme: Theme): Pages["Service"] => {
    const shown = render(theme)

    return Pages.of({
      policy: closedPage,
      signIn: flow(signIn, shown),
      consent: flow(consent, shown),
      device: flow(device, shown),
      deviceDone: flow(deviceDone, shown),
      approvalDone: flow(approvalDone, shown),
      logout: flow(logout, shown),
      loggedOut: flow(loggedOut, shown),
      error: flow(error, shown),
    })
  }

  static readonly layerThemed = (theme: Theme) => Layer.succeed(Pages, Pages.themed(theme))

  static readonly layer = Pages.layerThemed(defaultTheme)
}
