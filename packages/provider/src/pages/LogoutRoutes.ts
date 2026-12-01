import { InteractionId } from "../identifier/Ids.ts"
import { browserOf, respond } from "../http/HttpEndpoints.ts"
import { HttpOptions } from "../http/HttpOptions.ts"
import { EndSessionEndpoint } from "../logout/EndSessionEndpoint.ts"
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

    yield* router.add("GET", "/logout/:id", route(ask), { redactedParams: ["id"] })
    yield* router.add("POST", "/logout/:id", route(confirm), { redactedParams: ["id"] })
  }),
)
