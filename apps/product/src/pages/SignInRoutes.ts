import { InteractionId } from "@effect-oidc/core/Ids"
import { Interactions, type Visit } from "@effect-oidc/core/Interactions"
import { browserOf, formOf, respond } from "@effect-oidc/http/HttpEndpoints"
import { HttpOptions } from "@effect-oidc/http/HttpOptions"
import { Pages } from "@effect-oidc/ui-default/Pages"
import * as Problems from "@effect-oidc/ui-default/Problems"
import { Passkeys, SignInAnswer, SignInOptions } from "@effect-oidc/webauthn/Passkeys"
import { Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { AuditLog } from "../audit/AuditLog.ts"
import { Users } from "../users/Users.ts"
import * as PasskeyScript from "./PasskeyScript.ts"
import { Visitors } from "./Visitors.ts"

const decodePath = HttpRouter.schemaPathParams(Schema.Struct({ id: InteractionId }))

const decodeAnswer = Schema.decodeUnknownEffect(Schema.fromJsonString(SignInAnswer))

const NOT_RECOGNISED = "That passkey was not recognised. Try another one."

const USED_PASSKEY = ["hwk", "user"]

const fieldOf = (pairs: ReadonlyArray<readonly [string, string]>, name: string): string =>
  pairs.find(([key]) => key === name)?.[1] ?? ""

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const audit = yield* AuditLog
    const interactions = yield* Interactions
    const options = yield* HttpOptions
    const pages = yield* Pages
    const passkeys = yield* Passkeys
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

    const start = Effect.gen(function* () {
      yield* Effect.flatMap(visit, interactions.show)
      const started = yield* passkeys.startSignIn

      return yield* HttpServerResponse.schemaJson(SignInOptions)(started)
    })

    const holderOf = Effect.fnUntraced(function* (text: string) {
      const answer = yield* decodeAnswer(text)
      const passkey = yield* passkeys.signIn(answer)
      const user = yield* users.find(passkey.account)

      return Option.filter(user, ({ disabled }) => !disabled)
    })

    const recognised = (text: string) =>
      holderOf(text).pipe(
        Effect.catchTag(["CeremonyRefused", "SchemaError"], () => Effect.succeedNone),
      )

    const finish = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const visiting = yield* visit
      const shown = yield* interactions.show(visiting)
      const pairs = yield* formOf(request)
      const seen = visitors.seen(request)
      const holder = yield* recognised(fieldOf(pairs, "answer"))
      if (Option.isNone(holder)) {
        yield* audit.append({ _tag: "SignInFailed", reason: "passkey" }, undefined, seen)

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
      }

      const account = holder.value.id
      const answer = yield* interactions.signIn(visiting, { account, amr: USED_PASSKEY })
      yield* audit.append({ _tag: "SignedIn", method: "passkey" }, account, seen)

      return respond(answer, options)
    })

    yield* router.add("POST", "/interaction/:id/passkey-options", route(start))
    yield* router.add("POST", "/interaction/:id/passkey", route(finish))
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
