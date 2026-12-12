import { assert, layer } from "@effect/vitest"
import { Effect, Exit, Layer, Schema } from "effect"
import { HttpServer } from "effect/http"
import { HttpApiBuilder, OpenApi } from "effect/http-api"
import { Reply, answer, features, type Method } from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { HttpOptions } from "../http/HttpOptions.ts"
import * as Web from "../testing/Web.ts"
import * as OidcApi from "./OidcApi.ts"

const endpoint = (name: string, path: string, methods: ReadonlyArray<Method>) =>
  features({
    name,
    path,
    methods,
    handle: ({ method, parameters }) =>
      Effect.succeed(
        answer(
          Reply.cases.Document.make({
            caching: "Never",
            body: { name, method, asked: parameters.map(([key, value]) => `${key}=${value}`) },
          }),
        ),
      ),
  })

const Installed = Layer.effectDiscard(
  Features.add([
    ...endpoint("discovery", "/.well-known/openid-configuration", ["GET"]),
    ...endpoint("jwks", "/jwks", ["GET"]),
    ...endpoint("authorization", "/authorize", ["GET", "POST"]),
    ...endpoint("token", "/token", ["POST"]),
    ...endpoint("userinfo", "/userinfo", ["GET", "POST"]),
  ]),
)

const Options = Layer.succeed(HttpOptions, {
  stateCookie: false,
  interactionUrl: (id) => `/interaction/${id}`,
  logoutUrl: (id) => `/logout/${id}`,
  loggedOutPage: () => "",
  errorPage: () => "",
})

const Live = Layer.unwrap(
  Effect.map(Effect.context<Features.Features>(), (context) =>
    Web.Web.serving(
      HttpApiBuilder.layer(OidcApi.OidcApi).pipe(
        Layer.provide(OidcApi.layer),
        Layer.provide([Options, HttpServer.layerServices, Layer.succeedContext(context)]),
      ),
    ),
  ),
).pipe(Layer.provide(Installed), Layer.provide(Features.Features.layer))

const decodeBody = Schema.decodeEffect(
  Schema.fromJsonString(
    Schema.Struct({
      name: Schema.String,
      method: Schema.String,
      asked: Schema.Array(Schema.String),
    }),
  ),
)

const form: RequestInit = {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: "a=1",
}

layer(Live)("the provider as an HttpApi", (it) => {
  it.effect.each([
    ["/.well-known/openid-configuration", {}, "discovery", "GET", []],
    ["/jwks", {}, "jwks", "GET", []],
    ["/authorize?a=1", {}, "authorization", "GET", ["a=1"]],
    ["/authorize", form, "authorization", "POST", ["a=1"]],
    ["/token", form, "token", "POST", ["a=1"]],
    ["/userinfo", {}, "userinfo", "GET", []],
    ["/userinfo", form, "userinfo", "POST", ["a=1"]],
  ] as const)(
    "answers %s by the endpoint that is installed",
    Effect.fn(function* ([path, init, name, method, asked]) {
      const { body, status } = yield* Web.send(path, init)

      assert.strictEqual(status, 200)
      assert.deepStrictEqual(yield* decodeBody(body), { name, method, asked: [...asked] })
    }),
  )

  it.effect("describes what it serves", () =>
    Effect.gen(function* () {
      const { paths, tags } = yield* Effect.sync(() => OpenApi.fromApi(OidcApi.OidcApi))

      assert.deepStrictEqual(
        tags.map(({ name }) => name),
        ["OpenID Connect"],
      )
      assert.sameMembers(Object.keys(paths), [
        "/.well-known/openid-configuration",
        "/jwks",
        "/authorize",
        "/token",
        "/userinfo",
      ])
      assert.deepStrictEqual(OidcApi.servedNames, [
        "discovery",
        "jwks",
        "authorization",
        "token",
        "userinfo",
      ])
    }),
  )
})

layer(
  Web.Web.serving(
    HttpApiBuilder.layer(OidcApi.OidcApi).pipe(
      Layer.provide(OidcApi.layer),
      Layer.provide([Options, HttpServer.layerServices, Features.Features.layer]),
    ),
  ),
)("an HttpApi with nothing installed", (it) => {
  it.effect("does not pretend", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(Web.send("/jwks"))

      assert.isTrue(Exit.isFailure(exit) || exit.value.status === 500)
    }),
  )
})
