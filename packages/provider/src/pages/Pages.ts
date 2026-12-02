import type { Client } from "../client/Client.ts"
import type { Scope } from "../identifier/Ids.ts"
import { escape } from "../http/Html.ts"
import { closedPage, type PagePolicy } from "../http/Replies.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { leaveOnceLoaded } from "../internal/Scripts.ts"
import { Context, Layer, Option, Schema } from "effect"
import { button, image, render, sheet, speechOf, type Sheet } from "./Shell.ts"
import { defaultTheme, type Theme } from "./Theme.ts"
import { english, fill, say, type Words } from "./Words.ts"

export type Asked = { readonly locales?: ReadonlyArray<string> }

export type SignInView = Asked & {
  readonly client: Client
  readonly action: string
  readonly cancel: string
  readonly loginHint: string
  readonly again: string | undefined
  readonly keep: { readonly account: string; readonly action: string } | undefined
  readonly problem: string | undefined
}

export type ConsentView = Asked & {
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

export const terms = (client: Client, words: Words = english): string =>
  Option.match(decodeBranding(client.metadata), {
    onNone: () => "",
    onSome: ({ policy_uri, tos_uri }) => {
      const links = [...link(policy_uri, words.privacy), ...link(tos_uri, words.terms)]

      return links.length === 0 ? "" : `<p class="terms">${links.join(" · ")}</p>`
    },
  })

export const heading = ({ again, client }: SignInView, words: Words = english): string =>
  again === undefined
    ? `<h1>${say(words.signIn)}</h1><p>${say(words.toContinueTo, { app: client.name })}</p>`
    : `<h1>${say(words.signInAgain)}</h1><p>${say(words.stillYou, { account: again, app: client.name })}</p>`

const alert = (problem: string | undefined): string =>
  problem === undefined ? "" : `<p role="alert">${escape(problem)}</p>`

const signIn = (view: SignInView, words: Words): Sheet => {
  const { action, cancel, client, keep, loginHint, problem } = view
  const keeping =
    keep === undefined ? "" : button(keep.action, fill(words.continueAs, { account: keep.account }))

  return sheet(
    words.signIn,
    `${logo(client)}${heading(view, words)}${alert(problem)}${keeping}<form method="post" action="${escape(action)}"><label>${say(words.username)}<input name="username" autocomplete="username" required autofocus value="${escape(loginHint)}"></label><label>${say(words.password)}<input name="password" type="password" autocomplete="current-password" required></label><button class="main" id="sign-in">${say(words.signIn)}</button></form>${button(cancel, words.cancel)}${terms(client, words)}`,
  )
}

const scopeItem = (scope: Scope): string =>
  `<li><label><input type="checkbox" name="scope" value="${escape(scope)}" checked> ${escape(scope)}</label></li>`

const detailList = (details: ReadonlyArray<string>, words: Words): string =>
  details.length === 0
    ? ""
    : `<p>${say(words.alsoAsks)}</p><ul id="details">${details.map((each) => `<li>${escape(each)}</li>`).join("")}</ul>`

const consent = (view: ConsentView, words: Words): Sheet => {
  const { account, action, cancel, client, details, scopes } = view

  return sheet(
    words.allowAccess,
    `${logo(client)}<h1>${say(words.allowTitle, { app: client.name })}</h1><p>${say(words.allowAsks, { account })}</p><form method="post" action="${escape(action)}"><ul>${scopes.map(scopeItem).join("")}</ul>${detailList(details, words)}<button class="main" id="allow">${say(words.allow)}</button></form>${button(cancel, words.deny)}${terms(client, words)}`,
  )
}

const device = ({ action, code, problem }: DeviceView, words: Words): Sheet =>
  sheet(
    words.connectDevice,
    `<h1>${say(words.connectDevice)}</h1><p>${say(words.deviceHelp)}</p><form method="post" action="${escape(action)}"><label>${say(words.code)}<input name="user_code" required autocomplete="off" autocapitalize="characters" spellcheck="false" value="${escape(code)}"></label><p role="alert">${escape(problem)}</p><button class="main" id="connect">${say(words.next)}</button></form>`,
  )

type Ending = readonly [keyof Words, keyof Words]

const deviceTexts: { readonly [R in DeviceResult]: Ending } = {
  allowed: ["deviceAllowed", "deviceAllowedText"],
  denied: ["deviceDenied", "deviceDeniedText"],
  late: ["tooLate", "deviceTooLateText"],
}

const approvalTexts: { readonly [R in DeviceResult]: Ending } = {
  allowed: ["approvalAllowed", "approvalAllowedText"],
  denied: ["approvalDenied", "approvalDeniedText"],
  late: ["tooLate", "approvalTooLateText"],
}

const ended = ([title, text]: Ending, words: Words): Sheet =>
  sheet(words[title], `<h1>${say(words[title])}</h1><p>${say(words[text])}</p>`)

const logout = ({ action }: LogoutView, words: Words): Sheet =>
  sheet(
    words.signOut,
    `<h1>${say(words.signOutAsk)}</h1><p>${say(words.signOutHelp)}</p><form method="post" action="${escape(action)}"><button class="main" id="sign-out">${say(words.signOut)}</button></form>`,
  )

const leave = (next: string, words: Words): string =>
  `<p><a id="continue" href="${escape(next)}">${say(words.next)}</a></p><script>${leaveOnceLoaded.code}</script>`

const frame = (url: string, words: Words): string =>
  `<iframe src="${escape(url)}" title="${say(words.signingOut)}" hidden></iframe>`

const loggedOut = ({ frames, next }: LoggedOutView, words: Words): Sheet =>
  sheet(
    words.signedOutTitle,
    `<h1>${say(words.signedOut)}</h1>${frames.map((url) => frame(url, words)).join("")}${
      next === undefined ? `<p>${say(words.closePage)}</p>` : leave(next, words)
    }`,
  )

const onward = (next: string | undefined, words: Words): string =>
  next === undefined ? "" : `<p><a href="${escape(next)}">${say(words.goOn)}</a></p>`

const error = ({ code, description, next, title }: ErrorView, words: Words): Sheet => {
  const shown = title ?? words.somethingWrong

  return sheet(
    shown,
    `<h1>${escape(shown)}</h1><p>${escape(description)}</p>${onward(next, words)}<p><code>${escape(code)}</code></p>`,
  )
}

const asked = ({ locales = [] }: Asked): ReadonlyArray<string> => locales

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
    const shown =
      <V>(
        page: (view: V, words: Words) => Sheet,
        localesOf: (view: V) => ReadonlyArray<string> = () => [],
      ) =>
      (view: V): string => {
        const { lang, words } = speechOf(theme, localesOf(view))

        return render(theme, lang)(page(view, words))
      }

    return Pages.of({
      policy: closedPage,
      signIn: shown(signIn, asked),
      consent: shown(consent, asked),
      device: shown(device),
      deviceDone: shown((result: DeviceResult, words) => ended(deviceTexts[result], words)),
      approvalDone: shown((result: DeviceResult, words) => ended(approvalTexts[result], words)),
      logout: shown(logout),
      loggedOut: shown(loggedOut),
      error: shown(error),
    })
  }

  static readonly layerThemed = (theme: Theme) => Layer.succeed(Pages, Pages.themed(theme))

  static readonly layer = Pages.layerThemed(defaultTheme)
}
