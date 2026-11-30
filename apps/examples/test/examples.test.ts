import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { HttpRouter, HttpServer } from "effect/http"
import * as HttpApiRoutes from "../src/http-api/Routes.ts"
import { issuer } from "../src/Provider.ts"
import * as RouterRoutes from "../src/router/Routes.ts"
import * as RpcExample from "../src/rpc/Server.ts"
import { make } from "../src/web/handler.ts"
import worker from "../src/workers/worker.ts"

const serve = (routes: typeof RouterRoutes.layer) =>
  HttpRouter.toWebHandler(routes.pipe(Layer.provide(HttpServer.layerServices))).handler

const handlers: Readonly<Record<string, (request: Request) => Promise<Response>>> = {
  HttpRouter: (request) => serve(RouterRoutes.layer)(request),
  HttpApi: (request) => serve(HttpApiRoutes.layer)(request),
  "a web handler": (request) => make().handler(request),
  "a worker": (request) => worker.fetch(request),
}

const authorize = `${issuer}/authorize?${new URLSearchParams({
  client_id: "app",
  response_type: "code",
  scope: "openid",
  redirect_uri: "http://127.0.0.1:4000/callback",
  code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  code_challenge_method: "S256",
}).toString()}`

describe.each(Object.entries(handlers))("the example with %s", (_, handler) => {
  it.live("answers discovery and starts a sign-in", () =>
    Effect.gen(function* () {
      const discovery = yield* Effect.promise(() =>
        handler(new Request(`${issuer}/.well-known/openid-configuration`)),
      )
      const body = yield* Effect.promise(() => discovery.text())
      const asked = yield* Effect.promise(() => handler(new Request(authorize)))

      assert.include(body, `"issuer":"${issuer}"`)
      assert.match(asked.headers.get("location") ?? "", /^\/interaction\//)
    }),
  )
})

describe("the RPC example", () => {
  it.live("lists the endpoints", () =>
    Effect.gen(function* () {
      const { handler } = HttpRouter.toWebHandler(
        RpcExample.layer.pipe(Layer.provide(HttpServer.layerServices)),
      )
      const reply = yield* Effect.promise(() =>
        handler(
          new Request(`${issuer}/admin/rpc`, {
            method: "POST",
            body: `${JSON.stringify({ _tag: "Request", id: "1", tag: "oidc.endpoints", payload: null, headers: [] })}\n`,
          }),
        ),
      )
      const body = yield* Effect.promise(() => reply.text())

      assert.include(body, "userinfo")
    }),
  )
})
