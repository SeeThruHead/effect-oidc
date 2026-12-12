import { Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { addressOf } from "../http/ClientAddress.ts"
import { browserOf, respond } from "../http/HttpEndpoints.ts"
import { HttpOptions } from "../http/HttpOptions.ts"
import { InteractionId } from "../identifier/Ids.ts"
import { InteractionGone, type Visit } from "../interaction/Interactions.ts"
import { Pages } from "../pages/Pages.ts"
import * as Problems from "../pages/Problems.ts"
import { Answered, Step, type Problem } from "./Step.ts"
import { StepFlow, type Asked, type StepError } from "./StepFlow.ts"

export type Options = { readonly origins: ReadonlyArray<string> }

export const API = "/api/v1/interactions"

const decodePath = HttpRouter.schemaPathParams(Schema.Struct({ id: InteractionId }))

const decodeAnswered = Schema.decodeUnknownOption(Schema.toCodecJson(Answered))

const encodeStep = Schema.encodeSync(Schema.toCodecJson(Step))

const secret = { redactedParams: ["id"] }

const isGone = Step.isAnyOf(["Gone"])

const isFailed = Step.isAnyOf(["Failed"])

const statusOf = (step: Step): number => {
  if (isGone(step)) return 410
  if (isFailed(step)) return step.problem.code === "unavailable" ? 503 : 400

  return 200
}

const failed = (problem: Problem): Step => Step.cases.Failed.make({ problem })

const unavailable = failed({ code: "unavailable", words: "try again in a moment" })

const isInteractionGone = Schema.is(InteractionGone)

const stepFor = (error: StepError): Step =>
  isInteractionGone(error)
    ? Step.cases.Gone.make(error.next ? { next: error.next } : {})
    : unavailable

const visitOf = Effect.gen(function* () {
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

const unknownPath = <E, R>(
  route: Effect.Effect<HttpServerResponse.HttpServerResponse, E | Schema.SchemaError, R>,
) =>
  Effect.catchTag(route, "SchemaError", () =>
    Effect.succeed(HttpServerResponse.empty({ status: 404 })),
  )

const isJson = (request: HttpServerRequest.HttpServerRequest): boolean =>
  (request.headers["content-type"] ?? "").split(";")[0]?.trim() === "application/json"

export const document = {
  openapi: "3.1.0",
  info: { title: "Signing in, step by step", version: "1" },
  paths: {
    [`${API}/{id}`]: {
      parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
      get: {
        summary: "The step the sign-in is on",
        responses: {
          default: {
            description: "A step",
            content: { "application/json": { schema: { $ref: "#/components/schemas/Step" } } },
          },
        },
      },
      post: {
        summary: "Answer the step, by its id",
        requestBody: {
          required: true,
          content: { "application/json": { schema: { $ref: "#/components/schemas/Answered" } } },
        },
        responses: {
          default: {
            description: "The next step",
            content: { "application/json": { schema: { $ref: "#/components/schemas/Step" } } },
          },
        },
      },
    },
  },
  components: {
    schemas: {
      Step: Schema.toJsonSchemaDocument(Schema.toCodecJson(Step)).schema,
      Answered: Schema.toJsonSchemaDocument(Schema.toCodecJson(Answered)).schema,
    },
  },
}

export const layer = (options: Options) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const router = yield* HttpRouter.HttpRouter
      const flow = yield* StepFlow
      const http = yield* HttpOptions
      const pages = yield* Pages
      const { issuer } = yield* ProviderConfig
      const others = options.origins
      const allowed = [new URL(issuer).origin, ...others]

      const opened = (request: HttpServerRequest.HttpServerRequest) => {
        const origin = request.headers["origin"]

        return origin !== undefined && others.includes(origin)
          ? {
              "access-control-allow-origin": origin,
              "access-control-allow-credentials": "true",
              vary: "Origin",
            }
          : {}
      }

      const reply = (request: HttpServerRequest.HttpServerRequest, step: Step) =>
        HttpServerResponse.jsonUnsafe(encodeStep(step), {
          status: statusOf(step),
          headers: { "cache-control": "no-store", ...opened(request) },
        })

      const askedOf = Effect.gen(function* () {
        const request = yield* HttpServerRequest.HttpServerRequest
        const visit = yield* visitOf
        const asked: Asked = {
          visit,
          address: addressOf(request, http.trustedProxies),
          agent: request.headers["user-agent"] ?? "",
        }

        return { request, asked }
      })

      const current = Effect.gen(function* () {
        const { asked, request } = yield* askedOf
        const step = yield* Effect.catch(flow.current(asked), (error) =>
          Effect.succeed(stepFor(error)),
        )

        return reply(request, step)
      })

      const answer = Effect.gen(function* () {
        const { asked, request } = yield* askedOf
        if (!allowed.includes(request.headers["origin"] ?? ""))
          return reply(request, failed({ code: "not_allowed", words: "not from here" }))
        if (!isJson(request))
          return reply(request, failed({ code: "not_allowed", words: "send JSON" }))
        const body = yield* Effect.orElseSucceed(request.json, () => null)
        const answered = decodeAnswered(body)
        if (Option.isNone(answered))
          return reply(request, failed({ code: "not_allowed", words: "that is not an answer" }))

        const { answer: given, step } = answered.value
        const next = yield* Effect.catch(flow.answer(asked, step, given), (error) =>
          Effect.succeed(stepFor(error)),
        )

        return reply(request, next)
      })

      const preflight = Effect.gen(function* () {
        const request = yield* HttpServerRequest.HttpServerRequest
        const headers = opened(request)
        if (Object.keys(headers).length === 0) return HttpServerResponse.empty({ status: 403 })

        return HttpServerResponse.empty({
          status: 204,
          headers: {
            ...headers,
            "access-control-allow-methods": "GET, POST",
            "access-control-allow-headers": "content-type",
            "access-control-max-age": "600",
          },
        })
      })

      const finish = Effect.gen(function* () {
        const visit = yield* visitOf
        const done = yield* flow.finish(visit)

        return respond(done, http)
      })

      yield* router.add("GET", `${API}/:id`, unknownPath(current), secret)
      yield* router.add("POST", `${API}/:id`, unknownPath(answer), secret)
      yield* router.add("OPTIONS", `${API}/:id`, preflight, secret)
      yield* router.add("GET", "/interaction/:id/continue", Problems.shown(pages)(finish), secret)
      yield* router.add("GET", "/api/v1/openapi.json", HttpServerResponse.jsonUnsafe(document))
    }),
  )
