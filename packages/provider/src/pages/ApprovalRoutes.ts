import { APPROVE_PATH, ApprovalId, Backchannel } from "../approval/Backchannel.ts"
import { browserOf, respond } from "../http/HttpEndpoints.ts"
import { HttpOptions } from "../http/HttpOptions.ts"
import { Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest } from "effect/http"
import { Pages } from "./Pages.ts"
import { html, shown } from "./Problems.ts"

const decodePath = HttpRouter.schemaPathParams(Schema.Struct({ id: ApprovalId }))

const decodeResult = HttpRouter.schemaPathParams(
  Schema.Struct({ result: Schema.Literals(["allowed", "denied", "late"]) }),
)

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const backchannel = yield* Backchannel
    const options = yield* HttpOptions
    const pages = yield* Pages
    const route = shown(pages)

    const open = Effect.gen(function* () {
      const { id } = yield* decodePath
      const request = yield* HttpServerRequest.HttpServerRequest
      const { browser, session } = browserOf(request)
      const answer = yield* backchannel.verify({
        approval: id,
        browser: Option.fromUndefinedOr(browser),
        session: Option.fromUndefinedOr(session),
      })

      return respond(answer, options)
    })

    const done = Effect.map(decodeResult, ({ result }) => html(pages.approvalDone(result), 200))

    yield* router.add("GET", `${APPROVE_PATH}/:id`, route(open), { redactedParams: ["id"] })
    yield* router.add("GET", `${APPROVE_PATH}/done/:result`, route(done))
  }),
)
