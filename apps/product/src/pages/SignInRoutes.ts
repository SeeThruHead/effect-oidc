import { InteractionId } from "@effect-oidc/core/Ids"
import { Interactions, type Visit } from "@effect-oidc/core/Interactions"
import { Sessions } from "@effect-oidc/core/Sessions"
import { browserOf, formOf, respond } from "@effect-oidc/http/HttpEndpoints"
import { HttpOptions } from "@effect-oidc/http/HttpOptions"
import { Pages } from "@effect-oidc/ui-default/Pages"
import * as Problems from "@effect-oidc/ui-default/Problems"
import { Passkeys, SignInOptions } from "@effect-oidc/webauthn/Passkeys"
import { DateTime, Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { NOT_RECOGNISED, PasskeySignIn, USED_PASSKEY } from "../access/PasskeySignIn.ts"
import { valueOf } from "../admin/Forms.ts"
import { NotAllowed } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import { LinkMail } from "../mail/LinkMail.ts"
import { Email } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import * as PasskeyScript from "./PasskeyScript.ts"
import { linkSentPage, ownSignInPage, policy } from "./ProductPages.ts"
import { Visitors } from "./Visitors.ts"

const decodeEmail = Schema.decodeOption(Email)

const decodePath = HttpRouter.schemaPathParams(Schema.Struct({ id: InteractionId }))

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const { appName, emailSignIn } = yield* Settings
    const interactions = yield* Interactions
    const linkMail = yield* LinkMail
    const options = yield* HttpOptions
    const pages = yield* Pages
    const passkeys = yield* Passkeys
    const sessions = yield* Sessions
    const signIns = yield* PasskeySignIn
    const users = yield* Users
    const visitors = yield* Visitors
    const route = Problems.shown(pages)

    const visit = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const { id } = yield* decodePath
      const { browser, session } = browserOf(request)
      const visiting: Visit = {
        interaction: id,
        browser: Option.fromUndefinedOr(browser),
        session: Option.fromUndefinedOr(session),
      }

      return visiting
    })

    const challenge = Effect.flatMap(
      passkeys.startSignIn,
      HttpServerResponse.schemaJson(SignInOptions),
    )

    const presented = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const fields = yield* formOf(request)
      const seen = visitors.seen(request)
      const holder = yield* signIns.holderOf(valueOf(fields, "answer"), seen)

      return Option.map(holder, (user) => ({ user, seen }))
    })

    const startForApp = Effect.andThen(Effect.flatMap(visit, interactions.show), challenge)

    const finishForApp = Effect.gen(function* () {
      const visiting = yield* visit
      const shown = yield* interactions.show(visiting)
      const proven = yield* presented
      if (Option.isNone(proven))
        return Problems.html(
          pages.signIn({
            client: shown.client,
            action: `/interaction/${visiting.interaction}/sign-in`,
            cancel: `/interaction/${visiting.interaction}/deny`,
            loginHint: "",
            again: undefined,
            keep: undefined,
            problem: NOT_RECOGNISED,
          }),
          401,
          pages.policy,
        )

      const { seen, user } = proven.value
      const answer = yield* interactions.signIn(visiting, { account: user.id, amr: USED_PASSKEY })
      yield* signIns.recordFor(user, seen)

      return respond(answer, options)
    })

    const byEmail = emailSignIn && linkMail.isOn

    const showOwn = (problem: string | undefined, status: number) =>
      Problems.html(ownSignInPage({ appName, problem, byEmail }), status, policy)

    const sendLinkTo = Effect.fnUntraced(function* (address: string) {
      const email = decodeEmail(address.trim())
      if (Option.isNone(email)) return

      const found = yield* users.withEmail(email.value)
      if (Option.isSome(found))
        yield* linkMail.request({ account: found.value.id, purpose: "sign-in" })
    })

    const mailLink = Effect.gen(function* () {
      yield* visitors.fromOurPages
      if (!byEmail) return yield* new NotAllowed()

      const request = yield* HttpServerRequest.HttpServerRequest
      const fields = yield* formOf(request)
      yield* sendLinkTo(valueOf(fields, "email"))

      return Problems.html(linkSentPage(appName), 200)
    })

    const finishOwn = Effect.gen(function* () {
      yield* visitors.fromOurPages
      const proven = yield* presented
      if (Option.isNone(proven)) return showOwn(NOT_RECOGNISED, 401)

      const { seen, user } = proven.value
      const at = yield* DateTime.now
      const started = yield* sessions.start({ account: user.id, at, amr: USED_PASSKEY })
      yield* signIns.recordFor(user, seen)

      return respond(
        {
          reply: { _tag: "Redirect", location: "/account" },
          session: { _tag: "Start", session: started.token, id: started.session.id },
        },
        options,
      )
    })

    yield* router.add("POST", "/interaction/:id/passkey-options", route(startForApp))
    yield* router.add("POST", "/interaction/:id/passkey", route(finishForApp))
    yield* router.add("GET", "/sign-in", showOwn(undefined, 200))
    yield* router.add("POST", "/sign-in/passkey-options", route(challenge))
    yield* router.add("POST", "/sign-in/passkey", route(finishOwn))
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
