import { Grants } from "@effect-oidc/core/Grants"
import { Sessions, type Session } from "@effect-oidc/core/Sessions"
import { formOf, respond } from "@effect-oidc/http/HttpEndpoints"
import { HttpOptions } from "@effect-oidc/http/HttpOptions"
import { Pages } from "@effect-oidc/ui-default/Pages"
import * as Problems from "@effect-oidc/ui-default/Problems"
import { CredentialId } from "@effect-oidc/webauthn/Ids"
import { Passkeys, RegistrationAnswer, RegistrationOptions } from "@effect-oidc/webauthn/Passkeys"
import { DateTime, Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { Settings } from "../app/Settings.ts"
import { AuditLog, type AuditEvent } from "../audit/AuditLog.ts"
import { LinkToken, OneTimeLinks } from "../links/OneTimeLinks.ts"
import { displayName, type User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { accountPage, linkPage, policy } from "./ProductPages.ts"
import { SignedOut, Visitors } from "./Visitors.ts"

const linkPath = HttpRouter.schemaPathParams(Schema.Struct({ token: LinkToken }))

const passkeyPath = HttpRouter.schemaPathParams(Schema.Struct({ id: CredentialId }))

const decodeAnswer = Schema.decodeUnknownEffect(Schema.fromJsonString(RegistrationAnswer))

const NOT_ADDED = "That passkey could not be added. Try again."

const back = HttpServerResponse.redirect("/account", { status: 303 })

const USED_LINK = ["otp"]

const answerIn = (pairs: ReadonlyArray<readonly [string, string]>): string =>
  pairs.find(([key]) => key === "answer")?.[1] ?? ""

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const { appName } = yield* Settings
    const audit = yield* AuditLog
    const grants = yield* Grants
    const links = yield* OneTimeLinks
    const options = yield* HttpOptions
    const pages = yield* Pages
    const passkeys = yield* Passkeys
    const sessions = yield* Sessions
    const users = yield* Users
    const visitors = yield* Visitors
    const route = Problems.shown(pages)

    const me = Effect.flatMap(HttpServerRequest.HttpServerRequest, visitors.signedIn)

    const record = Effect.fnUntraced(function* (event: AuditEvent, user: User) {
      const request = yield* HttpServerRequest.HttpServerRequest

      yield* audit.append(event, user.id, visitors.seen(request))
    })

    const showLink = Effect.gen(function* () {
      const { token } = yield* linkPath

      return Problems.html(linkPage(`/link/${token}`, appName), 200)
    })

    const useLink = Effect.gen(function* () {
      const { token } = yield* linkPath
      const { account, purpose } = yield* links.use(token)
      const user = yield* users.find(account)
      const enabled = Option.filter(user, ({ disabled }) => !disabled)
      if (Option.isNone(enabled)) return yield* new SignedOut()

      const at = yield* DateTime.now
      const started = yield* sessions.start({ account, at, amr: USED_LINK })
      yield* record({ _tag: "LinkUsed", purpose }, enabled.value)

      return respond(
        {
          reply: { _tag: "Redirect", location: "/account" },
          session: { _tag: "Start", session: started.token, id: started.session.id },
        },
        options,
      )
    })

    const account = Effect.fnUntraced(function* (problem: string | undefined, status: number) {
      const { user } = yield* me
      const own = yield* passkeys.ofAccount(user.id)
      const open = yield* sessions.ofAccount(user.id)

      return Problems.html(
        accountPage({ user, passkeys: own, sessions: open.length, problem }),
        status,
        policy,
      )
    })

    const startPasskey = Effect.gen(function* () {
      const { user } = yield* me
      const started = yield* passkeys.startRegistration({
        account: user.id,
        username: user.username,
        displayName: displayName(user),
      })

      return yield* HttpServerResponse.schemaJson(RegistrationOptions)(started)
    })

    const register = Effect.fnUntraced(function* (user: User, text: string) {
      const answer = yield* decodeAnswer(text)

      return yield* passkeys.register(user.id, answer)
    })

    const addPasskey = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const { user } = yield* me
      const pairs = yield* formOf(request)
      const added = yield* register(user, answerIn(pairs)).pipe(
        Effect.asSome,
        Effect.catchTag(["CeremonyRefused", "SchemaError"], () => Effect.succeedNone),
      )
      if (Option.isNone(added)) return yield* account(NOT_ADDED, 400)
      yield* record({ _tag: "PasskeyAdded", name: added.value.name }, user)

      return back
    })

    const removePasskey = Effect.gen(function* () {
      const { user } = yield* me
      const { id } = yield* passkeyPath
      yield* passkeys.remove(user.id, id)
      yield* record({ _tag: "PasskeyRemoved", name: id }, user)

      return back
    })

    const endAll = Effect.fnUntraced(function* (user: User) {
      const open: ReadonlyArray<Session> = yield* sessions.ofAccount(user.id)
      const given = yield* grants.ofAccount(user.id)
      yield* Effect.forEach(open, sessions.end, { discard: true })
      yield* Effect.forEach(given, ({ id }) => grants.revoke(id), { discard: true })
    })

    const signOutEverywhere = Effect.gen(function* () {
      const { user } = yield* me
      yield* endAll(user)
      yield* record({ _tag: "SignedOutEverywhere" }, user)

      return respond(
        { reply: { _tag: "LoggedOut", frames: [] }, session: { _tag: "End" } },
        options,
      )
    })

    yield* router.add("GET", "/link/:token", route(showLink))
    yield* router.add("POST", "/link/:token", route(useLink))
    yield* router.add("GET", "/account", route(account(undefined, 200)))
    yield* router.add("POST", "/account/passkeys/options", route(startPasskey))
    yield* router.add("POST", "/account/passkeys", route(addPasskey))
    yield* router.add("POST", "/account/passkeys/:id/remove", route(removePasskey))
    yield* router.add("POST", "/account/sign-out-everywhere", route(signOutEverywhere))
  }),
)
