import { escape } from "@effect-oidc/http/Html"
import * as Default from "@effect-oidc/ui-default/Pages"
import { button, page } from "@effect-oidc/ui-default/Shell"
import type { Passkey } from "@effect-oidc/webauthn/Passkeys"
import { DateTime, Effect, Layer } from "effect"
import { displayName, type User } from "../users/User.ts"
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

const passkeyItem = (passkey: Passkey): string =>
  `<li>${escape(passkey.name)}<br><small>added ${DateTime.formatIsoDateUtc(passkey.createdAt)}</small>${button(`/account/passkeys/${passkey.id}/remove`, "Remove")}</li>`

export const accountPage = (view: {
  readonly user: User
  readonly passkeys: ReadonlyArray<Passkey>
  readonly sessions: number
  readonly problem: string | undefined
}): string =>
  page(
    "Your account",
    `<h1>${escape(displayName(view.user))}</h1><p>${escape(view.user.username)}</p>${
      view.passkeys.length === 0
        ? "<p>You have no passkey yet. Add one, or you cannot sign in again.</p>"
        : `<ul>${view.passkeys.map(passkeyItem).join("")}</ul>`
    }${passkeyForm({
      kind: "register",
      action: "/account/passkeys",
      optionsUrl: "/account/passkeys/options",
      fields: `<label>Name of the new passkey<input name="name" required maxlength="64" value="Passkey ${view.passkeys.length + 1}"></label>`,
      submit: "Add a passkey",
      problem: view.problem,
    })}<p>Signed in on ${view.sessions} ${view.sessions === 1 ? "browser" : "browsers"}.</p>${button("/account/sign-out-everywhere", "Sign out everywhere")}${scriptTag}`,
  )
