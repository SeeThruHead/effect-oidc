import { Effect, Layer, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { Actions, actions, ActionFailed, type Action } from "./Actions.ts"
import { document } from "./OpenApiDocument.ts"

const neverStored = { "cache-control": "no-store" }

const decodeBody = Schema.decodeEffect(Schema.fromJsonString(Schema.Json))

const badBody = new ActionFailed({ code: "BadInput", reason: "send JSON" })

const isJson = (contentType: string): boolean => /^application\/json\s*(?:;|$)/i.test(contentType)

const inputIn = Effect.fnUntraced(
  function* ({ takesInput }: Action, request: HttpServerRequest.HttpServerRequest) {
    if (!takesInput) return null
    if (!isJson(request.headers["content-type"] ?? "")) return yield* badBody
    const text = yield* request.text

    return yield* decodeBody(text)
  },
  Effect.catchTag(["HttpServerError", "SchemaError"], () => Effect.fail(badBody)),
)

const nothing = HttpServerResponse.empty({ status: 204, headers: neverStored })

const answered = (body: Schema.Json, status: number) =>
  HttpServerResponse.jsonUnsafe(body, { status, headers: neverStored })

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const { run } = yield* Actions

    const handle = (action: Action) =>
      Effect.gen(function* () {
        const request = yield* HttpServerRequest.HttpServerRequest
        const input = yield* inputIn(action, request)
        const value = yield* run(action, input, request.headers)

        return action.returnsNothing ? nothing : answered(value, 200)
      }).pipe(
        Effect.catchTag("ActionFailed", ({ code, reason, status }) =>
          Effect.succeed(answered({ error: code, reason }, status)),
        ),
      )

    yield* Effect.forEach(actions, (action) => router.add("POST", action.path, handle(action)), {
      discard: true,
    })
    yield* router.add("GET", "/api/openapi.json", HttpServerResponse.jsonUnsafe(document))
  }),
)
