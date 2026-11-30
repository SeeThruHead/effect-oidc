import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { ClientId } from "@effect-oidc/core/Ids"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import * as Failing from "../support/Failing.ts"
import {
  authorizeUrl,
  bearer,
  codeIn,
  consented,
  exchange,
  interactionOf,
  refresh,
  signIn,
  tokens,
} from "../support/Flow.ts"
import { AllAccounts, AllClients } from "../support/Provider.ts"

const { during } = Failing

const Site = Layer.unwrap(
  Effect.map(Failing.Faults, (faults) => {
    const provided = Layer.succeed(Failing.Faults, faults)

    return siteLayer({
      records: Failing.records.pipe(Layer.provide(provided)),
      registry: Failing.clients(AllClients).pipe(Layer.provide(provided)),
      accounts: Failing.accounts(AllAccounts).pipe(Layer.provide(provided)),
    })
  }),
).pipe(Layer.provideMerge(Failing.Faults.layer))

layer(Site)("when something behind the provider is down", (it) => {
  describe("authorization", () => {
    it.effect.each(["find sessions", "find consents", "insert grants", "insert codes"])(
      "with %s failing goes back to the app as server_error",
      Effect.fn(function* (fault) {
        const ada = yield* visitor
        yield* signIn(ada)
        const client = fault === "find consents" ? { client_id: "other" } : {}
        const reply = yield* during(fault, ada.get(authorizeUrl(client)))

        assert.strictEqual(reply.location.searchParams.get("error"), "server_error")
        assert.notInclude(reply.location.search, "down")
      }),
    )

    it.effect("answering an interaction another request just answered changes nothing", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        const reply = yield* during(
          "lost",
          ada.post(`${path}/sign-in`, { username: "ada", password: "right" }),
        )

        assert.strictEqual(reply.status, 410)
      }),
    )

    it.effect("reading clients from records that are down is a registry error", () =>
      Effect.gen(function* () {
        const registry = yield* ClientRegistry
        const error = yield* Effect.flip(
          during("find clients", registry.find(ClientId.make("web"))),
        )

        assert.strictEqual(error._tag, "ClientRegistryError")
      }).pipe(Effect.provide(ClientRegistry.layerRecords)),
    )

    it.effect("without clients shows an error page", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* during("clients", ada.get(authorizeUrl()))

        assert.strictEqual(reply.status, 400)
        assert.include(reply.body, "server_error")
      }),
    )

    it.effect.each(["find interactions", "insert sessions", "remove interactions"])(
      "answering an interaction with %s failing shows an error",
      Effect.fn(function* (fault) {
        const ada = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        const reply = yield* during(
          fault,
          ada.post(`${path}/sign-in`, { username: "ada", password: "right" }),
        )

        assert.strictEqual(reply.status, 500)
      }),
    )
  })

  describe("tokens", () => {
    it.effect.each(["find codes", "insert access-tokens", "conflict", "accounts", "clients"])(
      "with %s failing answer server_error",
      Effect.fn(function* (fault) {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada))
        const reply = yield* during(fault, exchange(ada, code))

        assert.strictEqual(reply.status, 500)
        assert.include(reply.json, { error: "server_error" })
      }),
    )

    it.effect("a code for an account that is gone is refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada))
        const reply = yield* during("account gone", exchange(ada, code))

        assert.include(reply.json, { error: "invalid_grant" })
      }),
    )

    it.effect("a refresh for an account that is gone is refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { refresh_token = "" } = yield* consented(ada)
        const reply = yield* during("account gone", refresh(ada, refresh_token))

        assert.include(reply.json, { error: "invalid_grant" })
      }),
    )

    it.effect("userinfo for an account that is gone is refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token } = yield* tokens(ada)
        const reply = yield* during("account gone", ada.get("/userinfo", bearer(access_token)))
        const down = yield* during("accounts", ada.get("/userinfo", bearer(access_token)))

        assert.include(reply.json, { error: "invalid_token" })
        assert.include(down.json, { error: "server_error" })
      }),
    )
  })

  it.effect("a JSON body that is not JSON is a bad request", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.send("/token", {
        method: "POST",
        headers: { "content-type": "application/json", dpop: "x" },
        body: "{",
      })
      const json = yield* ada.send("/token", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      })

      assert.strictEqual(reply.status, 400)
      assert.strictEqual(json.status, 401)
    }),
  )
})
