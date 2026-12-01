import { OidcApi } from "@effect-oidc/provider/http-api/OidcApi"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { OpenApi } from "effect/http-api"
import { Site, visitor } from "../support/Browser.ts"
import { authorizeUrl, bearer, exchange, signIn, codeIn, tokensIn, web } from "../support/Flow.ts"
import { callback, issuer } from "../support/Provider.ts"
import * as Provider from "../support/Provider.ts"

const Served = Site.layerHttpApi.pipe(Layer.provideMerge(Provider.layer()))

layer(Served)("the provider as an HttpApi", (it) => {
  it.effect("signs in, exchanges and answers userinfo", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* signIn(ada)
      const answered = yield* exchange(ada, codeIn(reply))
      const { access_token } = yield* tokensIn(answered.json)
      const info = yield* ada.get("/userinfo", bearer(access_token))
      const posted = yield* ada.post("/userinfo", { access_token })

      assert.deepStrictEqual(info.json, { sub: "ada" })
      assert.deepStrictEqual(posted.json, { sub: "ada" })
    }),
  )

  it.effect("takes the request as a form, and answers discovery and keys", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* ada.post("/authorize", {
        client_id: "web",
        response_type: "code",
        scope: "openid",
        redirect_uri: callback,
      })
      const discovery = yield* ada.get("/.well-known/openid-configuration")
      const jwks = yield* ada.get("/jwks")

      assert.match(asked.location.pathname, /^\/interaction\//)
      assert.include(discovery.json, { issuer })
      assert.property(jwks.json, "keys")
    }),
  )

  it.effect("keeps the protocol's own errors instead of schema errors", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const missing = yield* ada.get(authorizeUrl({ response_type: undefined }))
      const repeated = yield* ada.get(`${authorizeUrl()}&client_id=web`)
      const token = yield* ada.post("/token", {}, web)

      assert.strictEqual(missing.location.searchParams.get("error"), "invalid_request")
      assert.include(repeated.body, "repeated parameter")
      assert.include(token.json, { error: "invalid_request" })
    }),
  )

  it.effect("serves extension endpoints beside it, and its OpenAPI document", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const revoked = yield* ada.post("/revoke", { token: "x" }, web)
      const document = yield* ada.get("/openapi.json")

      assert.strictEqual(revoked.status, 200)
      assert.nestedProperty(document.json, "paths")
      assert.hasAllKeys(OpenApi.fromApi(OidcApi).paths, [
        "/.well-known/openid-configuration",
        "/jwks",
        "/authorize",
        "/token",
        "/userinfo",
      ])
    }),
  )
})
