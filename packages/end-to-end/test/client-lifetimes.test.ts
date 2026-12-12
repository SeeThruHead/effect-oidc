import { Authentication } from "@effect-oidc/provider/client/Client"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { Site, visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  basic,
  bearer,
  codeIn,
  exchange,
  interactionOf,
  offline,
  refresh,
  signIn,
  tokensIn,
} from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"

const { secret, webClient } = Provider

const brief = { access_token_lifetime: 60, refresh_token_lifetime: 600 }

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStatic([
      yield* webClient("brief", secret, { metadata: brief }),
      yield* webClient("front", secret, {
        authentication: Authentication.cases.Public.make({}),
        pkce: "Required",
        grantTypes: ["implicit"],
        responseTypes: ["id_token token"],
        metadata: brief,
      }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const site = Site.layer.pipe(Layer.provideMerge(Provider.layer({ registry: Clients })))

const credentials = basic("brief", secret)

layer(site)("a client's own token lifetimes", (it) => {
  it.effect("end its tokens sooner, and it is told so", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* signIn(ada, { client_id: "brief", ...offline })
      const consent = yield* ada.send(`${interactionOf(asked)}/consent`, {
        method: "POST",
        body: new URLSearchParams([
          ["scope", "openid"],
          ["scope", "offline_access"],
        ]),
      })
      const reply = yield* exchange(ada, codeIn(consent), {}, credentials)
      const { access_token, refresh_token = "" } = yield* tokensIn(reply.json)
      yield* TestClock.adjust("59 seconds")
      const during = yield* ada.get("/userinfo", bearer(access_token))
      yield* TestClock.adjust("1 second")
      const after = yield* ada.get("/userinfo", bearer(access_token))
      const renewed = yield* refresh(ada, refresh_token, {}, credentials)
      const next = yield* tokensIn(renewed.json)
      yield* TestClock.adjust("9 minutes")
      const late = yield* refresh(ada, next.refresh_token ?? "", {}, credentials)

      assert.deepInclude(reply.json, { expires_in: 60 })
      assert.deepInclude(renewed.json, { expires_in: 60 })
      assert.deepStrictEqual([during.status, after.status, late.status], [200, 401, 400])
    }),
  )

  it.effect("count for tokens from the authorization endpoint", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* signIn(ada, { client_id: "brief" })
      const reply = yield* ada.get(
        authorizeUrl({ client_id: "front", response_type: "id_token token", nonce: "n" }),
      )
      const fields = new URLSearchParams(reply.location.hash.slice(1))
      yield* TestClock.adjust("60 seconds")
      const after = yield* ada.get("/userinfo", bearer(fields.get("access_token") ?? ""))

      assert.strictEqual(fields.get("expires_in"), "60")
      assert.strictEqual(after.status, 401)
    }),
  )
})
