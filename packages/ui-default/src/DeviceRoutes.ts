import { Devices, VERIFY_PATH, userCodeFrom } from "@effect-oidc/grant-device/Devices"
import { browserOf, formOf, respond } from "@effect-oidc/http/HttpEndpoints"
import { HttpOptions } from "@effect-oidc/http/HttpOptions"
import { Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest } from "effect/http"
import { Pages } from "./Pages.ts"
import { html, shown } from "./Problems.ts"

const decodeQuery = HttpServerRequest.schemaSearchParams(
  Schema.Struct({ user_code: Schema.optionalKey(Schema.String) }),
)

const decodeResult = HttpRouter.schemaPathParams(
  Schema.Struct({ result: Schema.Literals(["allowed", "denied", "late"]) }),
)

const typed = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  const pairs = yield* formOf(request)

  return pairs.find(([name]) => name === "user_code")?.[1] ?? ""
})

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const devices = yield* Devices
    const options = yield* HttpOptions
    const pages = yield* Pages
    const route = shown(pages)

    const codePage = (code: string, problem: string, status: number) =>
      html(pages.device({ action: VERIFY_PATH, code, problem }), status, pages.policy)

    const ask = Effect.map(decodeQuery, ({ user_code = "" }) => codePage(user_code, "", 200))

    const verify = Effect.fnUntraced(function* (code: string) {
      const request = yield* HttpServerRequest.HttpServerRequest
      const { browser, session } = browserOf(request)
      const answer = yield* devices.verify({
        code: userCodeFrom(code),
        browser: Option.fromUndefinedOr(browser),
        session: Option.fromUndefinedOr(session),
      })

      return respond(answer, options)
    })

    const enter = Effect.gen(function* () {
      const code = yield* typed

      return yield* Effect.catchTag(verify(code), "DeviceCodeUnknown", ({ message }) =>
        Effect.succeed(codePage(code, message, 404)),
      )
    })

    const done = Effect.map(decodeResult, ({ result }) => html(pages.deviceDone(result), 200))

    yield* router.add("GET", VERIFY_PATH, route(ask))
    yield* router.add("POST", VERIFY_PATH, route(enter))
    yield* router.add("GET", `${VERIFY_PATH}/:result`, route(done))
  }),
)
