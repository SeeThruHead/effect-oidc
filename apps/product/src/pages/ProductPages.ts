import { escape } from "@effect-oidc/provider/http/Html"
import * as Default from "@effect-oidc/provider/pages/Pages"
import { button, render, sheet, speechOf, type Sheet } from "@effect-oidc/provider/pages/Shell"
import type { Theme } from "@effect-oidc/provider/pages/Theme"
import type { Words } from "@effect-oidc/provider/pages/Words"
import type { Passkey } from "@effect-oidc/passkeys/Passkeys"
import { DateTime, Effect, Layer, Option, Redacted } from "effect"
import type { Launchable } from "../account/SelfService.ts"
import { auditRows } from "../admin/AdminPages.ts"
import type { Fields } from "../admin/Forms.ts"
import type { ApiKeyView, AppView, SessionView } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import type { AuditEntry } from "../audit/AuditLog.ts"
import type { Whereabouts } from "../audit/Whereabouts.ts"
import type { Enrolment, Status } from "../passwords/Passwords.ts"
import { displayName, type User } from "../users/User.ts"
import * as Layout from "./Layout.ts"
import * as PasskeyScript from "./PasskeyScript.ts"
import * as PictureScript from "./PictureScript.ts"

export const policy = { script: "'self'", connect: "'self'" }

const scriptTag = `<script src="${PasskeyScript.PATH}" defer></script>`

const passkeyForm = (options: {
  readonly kind: "register" | "sign-in"
  readonly action: string
  readonly optionsUrl: string
  readonly fields: string
  readonly submit: string
  readonly problem: string | undefined
}): string =>
  `<form method="post" action="${escape(options.action)}" data-passkey="${options.kind}" data-options="${escape(options.optionsUrl)}"><input type="hidden" name="answer">${options.fields}<p role="alert">${escape(options.problem ?? "")}</p><button class="main" id="${options.kind}">${escape(options.submit)}</button></form>`

const stepBeside = (action: string, step: string): string => action.replace(/\/sign-in$/, step)

const passwordForm = (action: string): string =>
  `<form method="post" action="${escape(action)}"><label>Username<input name="username" required autocomplete="username"></label><label>Password<input name="password" type="password" required autocomplete="current-password"></label><label>Code, if you have set one up<input name="code" autocomplete="one-time-code"></label><button id="password">Sign in with a password</button></form>`

const signIn = (byPassword: boolean) => (view: Default.SignInView, words: Words) =>
  sheet(
    words.signIn,
    `${Default.logo(view.client)}${Default.heading(view, words)}${
      view.keep === undefined ? "" : button(view.keep.action, "Continue as the person signed in")
    }${passkeyForm({
      kind: "sign-in",
      action: stepBeside(view.action, "/passkey"),
      optionsUrl: stepBeside(view.action, "/passkey-options"),
      fields: "",
      submit: "Sign in with a passkey",
      problem: view.problem,
    })}${byPassword ? passwordForm(stepBeside(view.action, "/password")) : ""}${button(view.cancel, "Cancel")}${scriptTag}`,
  )

const OVER = ["interaction_gone", "link_gone", "signed_in"]

const leadingOn = (view: Default.ErrorView): Default.ErrorView =>
  OVER.includes(view.code) ? { next: "/account", ...view } : view

export const pagesFor = (theme: Theme, byPassword: boolean): Default.Pages["Service"] => {
  const plain = Default.Pages.themed(theme)

  return Default.Pages.of({
    ...plain,
    policy,
    signIn: (view) => {
      const { lang, words } = speechOf(theme, view.locales)

      return render(theme, lang)(signIn(byPassword)(view, words))
    },
    error: (view) => plain.error(leadingOn(view)),
  })
}

export const layer = Layer.effect(
  Default.Pages,
  Effect.map(Settings, ({ branding: { apps, theme }, passwords }) => {
    const own = pagesFor(theme, passwords)
    const forApp = (client: { readonly id: string }) => {
      const themed = apps[client.id]

      return themed === undefined ? own : pagesFor(themed, passwords)
    }

    return Default.Pages.of({
      ...own,
      signIn: (view) => forApp(view.client).signIn(view),
      consent: (view) => forApp(view.client).consent(view),
    })
  }),
)

export const linkSheet = (action: string, appName: string): Sheet =>
  sheet(
    appName,
    `<h1>Sign in to ${escape(appName)}</h1><p>This link works once.</p><form method="post" action="${escape(action)}"><button class="main" id="use-link">Continue</button></form>`,
  )

const emailForm = `<form method="post" action="/sign-in/email"><label>Email<input name="email" type="email" required autocomplete="email"></label><button id="email-link">Email me a link instead</button></form>`

export const ownSignInSheet = (view: {
  readonly appName: string
  readonly problem: string | undefined
  readonly byEmail: boolean
  readonly byPassword: boolean
}): Sheet =>
  sheet(
    "Sign in",
    `<h1>Sign in to ${escape(view.appName)}</h1>${passkeyForm({
      kind: "sign-in",
      action: "/sign-in/passkey",
      optionsUrl: "/sign-in/passkey-options",
      fields: "",
      submit: "Sign in with a passkey",
      problem: view.problem,
    })}${view.byPassword ? passwordForm("/sign-in/password") : ""}${view.byEmail ? emailForm : ""}${scriptTag}`,
  )

export const linkSentSheet = (appName: string): Sheet =>
  sheet(
    "Check your mail",
    `<h1>Check your mail</h1><p>If that address belongs to someone at ${escape(appName)}, a sign-in link is on its way. It works once, for 15 minutes.</p>`,
  )

const day = (at: DateTime.Utc): string => DateTime.formatIsoDateUtc(at)

const passkeyRow = (passkey: Passkey): ReadonlyArray<string> => [
  escape(passkey.name),
  day(passkey.createdAt),
  passkey.lastUsedAt === undefined ? "never" : day(passkey.lastUsedAt),
  Layout.action(`/account/passkeys/${passkey.id}/remove`, "Remove passkey", "danger"),
]

const passkeySection = (passkeys: ReadonlyArray<Passkey>, problem: string | undefined): string =>
  Layout.section(
    "Passkeys",
    Layout.table(
      ["Name", "Added", "Last used", ""],
      passkeys.map(passkeyRow),
      "You have no passkey yet. Add one, or you cannot sign in again.",
    ) +
      passkeyForm({
        kind: "register",
        action: "/account/passkeys",
        optionsUrl: "/account/passkeys/options",
        fields: `<p></p><label>Name of the new passkey<input name="name" required maxlength="64" value="Passkey ${passkeys.length + 1}"></label>`,
        submit: "Add a passkey",
        problem,
      }),
  )

type OpenSession = typeof SessionView.Type

const sessionRow = ({ expiresAt, id, isThisOne, signedInAt }: OpenSession) => [
  day(signedInAt),
  day(expiresAt),
  isThisOne ? "this browser" : Layout.action(`/account/sessions/${id}/end`, "Sign out"),
]

const launchRow = ({ address, name }: Launchable): ReadonlyArray<string> => [
  `<a href="${escape(address)}">${escape(name)}</a>`,
]

const appRow = ({ grant, name, since }: typeof AppView.Type): ReadonlyArray<string> => [
  escape(name),
  day(since),
  Layout.action(`/account/apps/${grant}/revoke`, "Revoke", "danger"),
]

const namesFields = ({ firstName, lastName }: User): Fields => [
  ["firstName", firstName],
  ["lastName", lastName],
]

const namesSection = (user: User): string => {
  const fields = namesFields(user)

  return Layout.section(
    "Your details",
    `<p>${escape(user.username)}${user.email === undefined ? "" : `, ${escape(user.email)}`}</p>${Layout.form(
      {
        action: "/account/names",
        submit: "Save",
        problem: undefined,
        body:
          Layout.input(fields, "firstName", "First name", 'maxlength="100"') +
          Layout.input(fields, "lastName", "Last name", 'maxlength="100"'),
      },
    )}`,
  )
}

const currentPicture = (address: string): string =>
  `<p><img src="${escape(address)}" alt="Your picture" width="96" height="96"></p>${Layout.action("/account/picture/remove", "Remove the picture", "danger")}<p></p>`

const pictureSection = (picture: Option.Option<string>): string =>
  Layout.section(
    "Your picture",
    `${Option.match(picture, { onNone: () => "", onSome: currentPicture })}<form method="post" action="/account/picture" data-picture><input type="hidden" name="picture"><label>A new picture<input type="file" accept="image/*" required></label><p role="alert"></p><button class="main">Use this picture</button></form>`,
  )

const keyRow = ({
  createdAt,
  expiresAt,
  id,
  name,
}: typeof ApiKeyView.Type): ReadonlyArray<string> => [
  escape(name),
  day(createdAt),
  expiresAt === undefined ? "never" : day(expiresAt),
  Layout.action(`/account/keys/${id}/remove`, "Remove key", "danger"),
]

const keysSection = (keys: ReadonlyArray<typeof ApiKeyView.Type>): string =>
  Layout.section(
    "API keys",
    `${Layout.table(["Name", "Made", "Ends", ""], keys.map(keyRow), "None yet.")}<p></p>${Layout.form(
      {
        action: "/account/keys",
        submit: "Make a key for a year",
        problem: undefined,
        body: `<label>Name of the new key<input name="name" required maxlength="64"></label>`,
      },
    )}`,
  )

const codeActions = (recoveryLeft: number): string =>
  `<p>Codes from your authenticator app are required with your password. ${recoveryLeft} recovery codes are left.</p>${Layout.action("/account/code/remove", "Turn codes off", "danger")}`

const passwordActions = ({ recoveryLeft }: Status): string => {
  const codes = Option.match(recoveryLeft, {
    onNone: () => Layout.action("/account/code/start", "Require a code too"),
    onSome: codeActions,
  })

  return `<p></p><div class="actions">${codes}${Layout.action("/account/password/remove", "Remove the password", "danger")}</div>`
}

const passwordSection = (status: Status): string =>
  Layout.section(
    "Password",
    Layout.form({
      action: "/account/password",
      submit: status.isSet ? "Change the password" : "Set a password",
      problem: undefined,
      body: `<label>New password, at least 12 characters<input name="password" type="password" minlength="12" maxlength="256" required autocomplete="new-password"></label>`,
    }) + (status.isSet ? passwordActions(status) : ""),
  )

export const codePage = (view: {
  readonly frame: Layout.Frame
  readonly enrolment: Enrolment
  readonly problem: string | undefined
}): string =>
  Layout.layout(
    view.frame,
    "Set up codes",
    `<section><p>Type this key into your authenticator app, or ${Layout.link(Redacted.value(view.enrolment.uri), "open it there")}, then enter the code it shows.</p><output>${escape(Redacted.value(view.enrolment.secret))}</output><p></p>${Layout.form(
      {
        action: "/account/code",
        submit: "Confirm",
        problem: view.problem,
        body: `<label>Code<input name="code" inputmode="numeric" required autocomplete="one-time-code"></label>`,
      },
    )}</section>`,
  )

export const recoveryPage = (frame: Layout.Frame, codes: ReadonlyArray<string>): string =>
  Layout.layout(
    frame,
    "Recovery codes",
    `<section><p>Keep these somewhere safe. Each one works once in place of a code, and they are not shown again.</p><output>${codes.map(escape).join("<br>")}</output><p></p>${Layout.link("/account", "Done")}</section>`,
  )

export const accountPage = (view: {
  readonly frame: Layout.Frame
  readonly user: User
  readonly passkeys: ReadonlyArray<Passkey>
  readonly sessions: ReadonlyArray<OpenSession>
  readonly apps: ReadonlyArray<typeof AppView.Type>
  readonly launchable: ReadonlyArray<Launchable>
  readonly keys: ReadonlyArray<typeof ApiKeyView.Type>
  readonly audit: ReadonlyArray<AuditEntry>
  readonly password: Status | undefined
  readonly picture: Option.Option<string>
  readonly whereabouts: Whereabouts
  readonly problem: string | undefined
}): string =>
  Layout.layout(
    view.frame,
    displayName(view.user),
    [
      passkeySection(view.passkeys, view.problem),
      view.password === undefined ? "" : passwordSection(view.password),
      namesSection(view.user),
      pictureSection(view.picture),
      Layout.section(
        "Where you are signed in",
        `${Layout.table(["Signed in", "Until", ""], view.sessions.map(sessionRow), "")}<p></p>${Layout.action("/account/sign-out-everywhere", "Sign out everywhere")}`,
      ),
      Layout.section(
        "Your apps",
        Layout.table(["App"], view.launchable.map(launchRow), "None that can be opened from here."),
      ),
      Layout.section(
        "Apps you have signed in to",
        Layout.table(["App", "Since", ""], view.apps.map(appRow), "None yet."),
      ),
      keysSection(view.keys),
      Layout.section(
        "What happened on your account, newest first (UTC)",
        Layout.table(
          ["When", "Who", "What", "From"],
          auditRows(view.audit, () => "you", view.whereabouts),
          "Nothing yet.",
        ) + view.whereabouts.credit,
      ),
      scriptTag,
      `<script src="${PictureScript.PATH}" defer></script>`,
    ].join(""),
  )
