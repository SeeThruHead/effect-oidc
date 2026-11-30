import { escape } from "@effect-oidc/http/Html"
import * as Default from "@effect-oidc/ui-default/Pages"
import { button, page } from "@effect-oidc/ui-default/Shell"
import type { Passkey } from "@effect-oidc/webauthn/Passkeys"
import { DateTime, Effect, Layer } from "effect"
import { auditRows } from "../admin/AdminPages.ts"
import type { Fields } from "../admin/Forms.ts"
import type { AppView, SessionView } from "../api/Contract.ts"
import type { AuditEntry } from "../audit/AuditLog.ts"
import { displayName, type User } from "../users/User.ts"
import * as Layout from "./Layout.ts"
import * as PasskeyScript from "./PasskeyScript.ts"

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

const signIn = (view: Default.SignInView): string =>
  page(
    "Sign in",
    `${Default.logo(view.client)}${Default.heading(view)}${
      view.keep === undefined ? "" : button(view.keep.action, "Continue as the person signed in")
    }${passkeyForm({
      kind: "sign-in",
      action: stepBeside(view.action, "/passkey"),
      optionsUrl: stepBeside(view.action, "/passkey-options"),
      fields: "",
      submit: "Sign in with a passkey",
      problem: view.problem,
    })}${button(view.cancel, "Cancel")}${scriptTag}`,
  )

export const layer = Layer.effect(
  Default.Pages,
  Effect.map(Default.Pages, (pages) => Default.Pages.of({ ...pages, policy, signIn })),
).pipe(Layer.provide(Default.Pages.layer))

export const linkPage = (action: string, appName: string): string =>
  page(
    appName,
    `<h1>Sign in to ${escape(appName)}</h1><p>This link works once.</p><form method="post" action="${escape(action)}"><button class="main" id="use-link">Continue</button></form>`,
  )

const emailForm = `<form method="post" action="/sign-in/email"><label>Email<input name="email" type="email" required autocomplete="email"></label><button id="email-link">Email me a link instead</button></form>`

export const ownSignInPage = (view: {
  readonly appName: string
  readonly problem: string | undefined
  readonly byEmail: boolean
}): string =>
  page(
    "Sign in",
    `<h1>Sign in to ${escape(view.appName)}</h1>${passkeyForm({
      kind: "sign-in",
      action: "/sign-in/passkey",
      optionsUrl: "/sign-in/passkey-options",
      fields: "",
      submit: "Sign in with a passkey",
      problem: view.problem,
    })}${view.byEmail ? emailForm : ""}${scriptTag}`,
  )

export const linkSentPage = (appName: string): string =>
  page(
    "Check your mail",
    `<h1>Check your mail</h1><p>If that address belongs to someone at ${escape(appName)}, a sign-in link is on its way. It works once, for 15 minutes.</p>`,
  )

const day = (at: DateTime.Utc): string => DateTime.formatIsoDateUtc(at)

const passkeyRow = (passkey: Passkey): ReadonlyArray<string> => [
  escape(passkey.name),
  day(passkey.createdAt),
  passkey.lastUsedAt === undefined ? "never" : day(passkey.lastUsedAt),
  Layout.action(`/account/passkeys/${passkey.id}/remove`, "Remove", "danger"),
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

export const accountPage = (view: {
  readonly frame: Layout.Frame
  readonly user: User
  readonly passkeys: ReadonlyArray<Passkey>
  readonly sessions: ReadonlyArray<OpenSession>
  readonly apps: ReadonlyArray<typeof AppView.Type>
  readonly audit: ReadonlyArray<AuditEntry>
  readonly problem: string | undefined
}): string =>
  Layout.layout(
    view.frame,
    displayName(view.user),
    [
      passkeySection(view.passkeys, view.problem),
      namesSection(view.user),
      Layout.section(
        "Where you are signed in",
        `${Layout.table(["Signed in", "Until", ""], view.sessions.map(sessionRow), "")}<p></p>${Layout.action("/account/sign-out-everywhere", "Sign out everywhere")}`,
      ),
      Layout.section(
        "Apps you have signed in to",
        Layout.table(["App", "Since", ""], view.apps.map(appRow), "None yet."),
      ),
      Layout.section(
        "What happened on your account, newest first (UTC)",
        Layout.table(
          ["When", "Who", "What", "From"],
          auditRows(view.audit, () => "you"),
          "Nothing yet.",
        ),
      ),
      scriptTag,
    ].join(""),
  )
