import { Interactions } from "@effect-oidc/provider/interaction/Interactions"
import { formOf, respond } from "@effect-oidc/provider/http/HttpEndpoints"
import { HttpOptions } from "@effect-oidc/provider/http/HttpOptions"
import { formsTo } from "@effect-oidc/provider/http/Replies"
import { groupOf } from "@effect-oidc/provider/http/ClientAddress"
import { Tries, type Limit } from "@effect-oidc/provider/tries/Tries"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { render } from "@effect-oidc/provider/pages/Shell"
import { Passkeys, SignInOptions } from "@effect-oidc/passkeys/Passkeys"
import { Duration, Effect, Layer, Option, Redacted, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { NOT_RECOGNISED, PasskeySignIn, USED_PASSKEY } from "../access/PasskeySignIn.ts"
import { SignInLog } from "../access/SignInLog.ts"
import { valueOf } from "../admin/Forms.ts"
import { NotAllowed } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import { AuditLog, type Seen } from "../audit/AuditLog.ts"
import { LinkMail } from "../mail/LinkMail.ts"
import { Passwords, type Attempt } from "../passwords/Passwords.ts"
import { Email } from "../users/User.ts"
import * as PasskeyScript from "./PasskeyScript.ts"
import { linkSentSheet, ownSignInSheet, policy } from "./ProductPages.ts"
import { currentVisit, makeStartOwnSession, refusedView } from "./SignInSteps.ts"
import { Visitors } from "./Visitors.ts"

const decodeEmail = Schema.decodeOption(Email)

const NO_MATCH = "That did not match. Check the username, password and code."

const posted = Effect.flatMap(HttpServerRequest.HttpServerRequest, formOf)

const secret = { redactedParams: ["id"] }

const linkLimits = (email: string, from: Option.Option<string>): ReadonlyArray<Limit> => [
  { name: `link ${email}`, most: 5, within: Duration.hours(1) },
  ...Option.toArray(
    Option.map(from, (address) => ({
      name: `links from ${groupOf(address)}`,
      most: 20,
      within: Duration.hours(1),
    })),
  ),
]

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const { appName, branding, emailSignIn } = yield* Settings
    const audit = yield* AuditLog
    const interactions = yield* Interactions
    const linkMail = yield* LinkMail
    const options = yield* HttpOptions
    const pages = yield* Pages
    const passkeys = yield* Passkeys
    const passwords = yield* Passwords
    const signInLog = yield* SignInLog
    const signIns = yield* PasskeySignIn
    const tries = yield* Tries
    const startOwnSession = yield* makeStartOwnSession
    const visitors = yield* Visitors
    const route = Problems.shown(pages)
    const byEmail = emailSignIn && linkMail.isOn
    const onSheet = render(branding.theme)

    const seen = Effect.map(HttpServerRequest.HttpServerRequest, visitors.seen)

    const challenge = Effect.flatMap(
      passkeys.startSignIn,
      HttpServerResponse.schemaJson(SignInOptions),
    )

    const withPasskey = Effect.gen(function* () {
      const fields = yield* posted
      const from = yield* seen
      const holder = yield* signIns.holderOf(valueOf(fields, "answer"), from)
      yield* Effect.transposeOption(Option.map(holder, ({ user }) => signIns.recordFor(user, from)))

      return Option.map(holder, (held) => ({ ...held, amr: USED_PASSKEY }))
    })

    const tried = Effect.fnUntraced(function* (attempt: Attempt, from: Seen) {
      const verified = yield* passwords.check(attempt)
      yield* Option.match(verified, {
        onNone: () => audit.append({ _tag: "SignInFailed", reason: "password" }, undefined, from),
        onSome: ({ user }) =>
          signInLog.record({ _tag: "SignedIn", method: "password" }, user.id, from),
      })

      return verified
    })

    const withPassword = Effect.gen(function* () {
      if (!passwords.isOn) return yield* new NotAllowed()
      const fields = yield* posted
      const from = yield* seen
      const address = yield* Effect.map(HttpServerRequest.HttpServerRequest, visitors.placeOf)

      return yield* tried(
        {
          address,
          username: valueOf(fields, "username"),
          password: Redacted.make(valueOf(fields, "password")),
          code: valueOf(fields, "code"),
        },
        from,
      )
    })

    type Proof = typeof withPasskey | typeof withPassword

    const startForApp = Effect.andThen(Effect.flatMap(currentVisit, interactions.show), challenge)

    const finishForApp = Effect.fnUntraced(function* (proof: Proof, problem: string) {
      const visit = yield* currentVisit
      const shown = yield* interactions.show(visit)
      const proven = yield* proof
      if (Option.isNone(proven))
        return Problems.html(pages.signIn(refusedView(visit, shown, problem)), 401, {
          ...pages.policy,
          forms: formsTo(shown.request.target.redirectUri),
        })

      const { amr, asOf, user } = proven.value
      const answer = yield* interactions.signIn(visit, { account: user.id, amr, asOf })

      return respond(answer, options)
    })

    const showOwn = (problem: string | undefined, status: number) =>
      Problems.html(
        onSheet(ownSignInSheet({ appName, problem, byEmail, byPassword: passwords.isOn })),
        status,
        policy,
      )

    const finishOwn = Effect.fnUntraced(function* (proof: Proof, problem: string) {
      yield* visitors.fromOurPages
      const proven = yield* proof
      if (Option.isNone(proven)) return showOwn(problem, 401)

      const { amr, asOf, user } = proven.value

      return yield* startOwnSession({ account: user.id, amr, asOf })
    })

    const sendLinkTo = Effect.fnUntraced(function* (address: string, from: Option.Option<string>) {
      const email = decodeEmail(address.trim().toLowerCase())
      if (Option.isNone(email)) return

      const mayAsk = yield* tries.allows(linkLimits(email.value, from))
      if (mayAsk) yield* linkMail.requestFor(email.value)
    })

    const mailLink = Effect.gen(function* () {
      yield* visitors.fromOurPages
      if (!byEmail) return yield* new NotAllowed()

      const fields = yield* posted
      const from = yield* Effect.map(HttpServerRequest.HttpServerRequest, visitors.placeOf)
      yield* sendLinkTo(valueOf(fields, "email"), from)

      return Problems.html(onSheet(linkSentSheet(appName)), 200)
    })

    yield* router.add("POST", "/interaction/:id/passkey-options", route(startForApp), secret)
    yield* router.add(
      "POST",
      "/interaction/:id/passkey",
      route(finishForApp(withPasskey, NOT_RECOGNISED)),
      secret,
    )
    yield* router.add(
      "POST",
      "/interaction/:id/password",
      route(finishForApp(withPassword, NO_MATCH)),
      secret,
    )
    yield* router.add("GET", "/sign-in", showOwn(undefined, 200))
    yield* router.add("POST", "/sign-in/passkey-options", route(challenge))
    yield* router.add("POST", "/sign-in/passkey", route(finishOwn(withPasskey, NOT_RECOGNISED)))
    yield* router.add("POST", "/sign-in/password", route(finishOwn(withPassword, NO_MATCH)))
    yield* router.add("POST", "/sign-in/email", route(mailLink))
    yield* router.add(
      "GET",
      PasskeyScript.PATH,
      HttpServerResponse.text(PasskeyScript.script, {
        contentType: "text/javascript; charset=utf-8",
        headers: { "cache-control": "public, max-age=3600", "x-content-type-options": "nosniff" },
      }),
    )
  }),
)
