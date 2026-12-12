import { Reply, SessionChange } from "@effect-oidc/provider/endpoint/Endpoint"
import type { SignIn } from "@effect-oidc/provider/grant/Grant"
import { InteractionId } from "@effect-oidc/provider/identifier/Ids"
import type { Shown, Visit } from "@effect-oidc/provider/interaction/Interactions"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import { browserOf, respond } from "@effect-oidc/provider/http/HttpEndpoints"
import { HttpOptions } from "@effect-oidc/provider/http/HttpOptions"
import type { SignInView } from "@effect-oidc/provider/pages/Pages"
import { DateTime, Effect, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest } from "effect/http"

const decodePath = HttpRouter.schemaPathParams(Schema.Struct({ id: InteractionId }))

export const currentVisit = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  const { id } = yield* decodePath
  const { browser, session } = browserOf(request)
  const visit: Visit = {
    interaction: id,
    browser: Option.fromUndefinedOr(browser),
    session: Option.fromUndefinedOr(session),
  }

  return visit
})

export const refusedView = ({ interaction }: Visit, shown: Shown, problem: string): SignInView => ({
  client: shown.client,
  action: `/interaction/${interaction}/sign-in`,
  cancel: `/interaction/${interaction}/deny`,
  loginHint: "",
  again: undefined,
  keep: undefined,
  problem,
})

export const makeStartOwnSession = Effect.gen(function* () {
  const options = yield* HttpOptions
  const sessions = yield* Sessions

  return Effect.fn("SignInSteps.startOwnSession")(function* (proven: Omit<SignIn, "at">) {
    const at = yield* DateTime.now
    const started = yield* sessions.start({ ...proven, at })

    return respond(
      {
        reply: Reply.cases.Redirect.make({ location: "/account" }),
        session: SessionChange.cases.Start.make({ session: started.token, id: started.session.id }),
      },
      options,
    )
  })
})
