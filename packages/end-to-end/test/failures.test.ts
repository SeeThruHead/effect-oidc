import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Records } from "@effect-oidc/provider/storage/Records"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Layer, Option, Ref } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import * as Failing from "@effect-oidc/provider/testing/Failing"
import {
  authorizeUrl,
  bearer,
  codeIn,
  consented,
  exchange,
  interactionOf,
  passTime,
  refresh,
  signIn,
  tokens,
  web,
} from "../support/Flow.ts"
import { AllAccounts, AllClients } from "../support/Provider.ts"
import { Receiver } from "@effect-oidc/provider/testing/Receiver"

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

const Purged = Records.layerPurge(Duration.hours(1)).pipe(
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
)

layer(Purged)("purging", (it) => {
  it.effect("removes what ran out every hour, and goes on after a failure", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const address = { table: "things", key: "a" }
      const expiresAt = DateTime.add(yield* DateTime.now, { minutes: 30 })
      yield* records.insert({ ...address, value: 1, tags: [], expiresAt })
      yield* during("purge", TestClock.adjust("1 hour"))
      const afterFailure = yield* records.find(address)
      yield* TestClock.adjust("1 hour")
      const afterward = yield* records.find(address)

      assert.isTrue(Option.isSome(afterFailure))
      assert.isTrue(Option.isNone(afterward))
    }),
  )
})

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

  describe("logout", () => {
    const signedInHint = Effect.gen(function* () {
      const ada = yield* visitor
      const { id_token = "" } = yield* tokens(ada)

      return { ada, url: `/end-session?id_token_hint=${id_token}` }
    })

    it.effect.each(["insert logout-outbox", "remove sessions", "tagged grants", "clients"])(
      "with %s failing shows an error, and the session is still there to end",
      Effect.fn(function* (fault) {
        const { ada, url } = yield* signedInHint
        const failed = yield* during(fault, ada.get(url))
        const again = yield* ada.get(url)

        assert.strictEqual(failed.status, 400)
        assert.include(failed.body, "server_error")
        assert.include(again.body, "You are signed out")
      }),
    )

    it.effect("confirming with records down is an error, not a sign-out", () =>
      Effect.gen(function* () {
        const { ada } = yield* signedInHint
        const asked = yield* ada.get("/end-session")
        const failed = yield* during("tagged grants", ada.post(asked.location.pathname, {}))

        assert.strictEqual(failed.status, 500)
      }),
    )

    it.effect("a client whose settings cannot be read has no return address", () =>
      Effect.gen(function* () {
        const nobody = yield* visitor
        const reply = yield* nobody.get(
          "/end-session?client_id=muddled&post_logout_redirect_uri=https://app.example/x",
        )

        assert.strictEqual(reply.status, 400)
      }),
    )

    it.effect("the worker outlives records being down and a client being gone", () =>
      Effect.gen(function* () {
        const { statuses } = yield* Receiver
        yield* Ref.set(statuses, 503)
        const { ada, url } = yield* signedInHint
        yield* ada.get(url)
        yield* during("tagged logout-outbox", passTime(2))
        yield* during("no clients", passTime(3))
        yield* Ref.set(statuses, 200)
        const { received } = yield* Receiver
        const before = yield* Ref.get(received)
        yield* passTime(30)
        const after = yield* Ref.get(received)

        assert.strictEqual(after.length, before.length)
      }),
    )
  })

  it.effect("introspecting a token whose client is gone says inactive", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { access_token } = yield* tokens(ada)
      const reply = yield* during(
        "client gone after",
        ada.post("/introspect", { token: access_token }, web),
      )

      assert.deepStrictEqual(reply.json, { active: false })
    }),
  )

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
