import { InteractionId } from "@effect-oidc/core/Ids"
import { browserOf, respond } from "@effect-oidc/http/HttpEndpoints"
import { HttpOptions } from "@effect-oidc/http/HttpOptions"
import { EndSessionEndpoint } from "@effect-oidc/logout/EndSessionEndpoint"
import { Effect, Layer, Schema } from "effect"
import { HttpRouter, HttpServerRequest } from "effect/http"
import { Pages } from "./Pages.ts"
import { html, shown } from "./Problems.ts"

const decodePath = HttpRouter.schemaPathParams(Schema.Struct({ id: InteractionId }))

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const endSession = yield* EndSessionEndpoint
    const pages = yield* Pages
    const options = yield* HttpOptions

    const route = shown(pages)

    const ask = Effect.gen(function* () {
      const { id } = yield* decodePath

      return html(pages.logout({ action: `/logout/${id}` }), 200)
    })

    const confirm = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const { id } = yield* decodePath
      const answer = yield* endSession.confirm({ interaction: id, call: browserOf(request) })

      return respond(answer, options)
    })

    yield* router.add("GET", "/logout/:id", route(ask))
    yield* router.add("POST", "/logout/:id", route(confirm))
  }),
)
