import { Client } from "@effect-oidc/core/Client"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { Consents } from "@effect-oidc/core/Consents"
import { IdTokens } from "@effect-oidc/core/IdTokens"
import { ClientId, Scope } from "@effect-oidc/core/Ids"
import { KeyStore } from "@effect-oidc/core/KeyStore"
import { Records } from "@effect-oidc/core/Records"
import * as Registry from "@effect-oidc/core/Registry"
import { Sessions } from "@effect-oidc/core/Sessions"
import * as Table from "@effect-oidc/core/Table"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Cause, DateTime, Effect, Exit, Option, Redacted, Schema } from "effect"
import { Jwk, Jwt } from "effect/jose"
import { TestClock } from "effect/testing"
import { account, issuer, layer as providerLayer, secret, webClient } from "../support/Provider.ts"

const openid = Scope.make("openid")

const email = Scope.make("email")

layer(providerLayer())("state", (provided) => {
  describe("sessions", () => {
    provided.effect("are listed for an account until they end or run out", () =>
      Effect.gen(function* () {
        const sessions = yield* Sessions
        const at = yield* DateTime.now
        const first = yield* sessions.start({ account: account.id, at })
        const second = yield* sessions.start({ account: account.id, at })
        const both = yield* sessions.ofAccount(account.id)
        yield* sessions.end(first.session)
        const one = yield* sessions.ofAccount(account.id)
        const ended = yield* sessions.find(first.token)
        yield* TestClock.adjust("14 days")
        const none = yield* sessions.ofAccount(account.id)

        assert.strictEqual(both.length, 2)
        assert.deepStrictEqual(one, [second.session])
        assert.isTrue(Option.isNone(ended))
        assert.deepStrictEqual(none, [])
      }),
    )
  })

  describe("consents", () => {
    provided.effect("add up, and can be withdrawn", () =>
      Effect.gen(function* () {
        const consents = yield* Consents
        const pair = { account: account.id, client: ClientId.make("web") }
        yield* consents.grant(pair, [openid])
        yield* consents.grant(pair, [email])
        const granted = yield* consents.granted(pair)
        yield* consents.withdraw(pair)
        const withdrawn = yield* consents.granted(pair)

        assert.deepStrictEqual(granted, [openid, email])
        assert.deepStrictEqual(withdrawn, [])
      }),
    )
  })

  describe("ID token hints", () => {
    provided.effect("from another issuer are refused", () =>
      Effect.gen(function* () {
        const idTokens = yield* IdTokens
        const keys = yield* KeyStore
        const key = yield* keys.signing("RS256")
        const sign = (iss: string) =>
          Jwt.sign(Schema.JsonObject, { iss, sub: "ada", aud: "web" }, key)
        const ours = yield* sign(issuer)
        const theirs = yield* sign("https://evil.example")
        const verified = yield* idTokens.verifyHint(Redacted.value(ours))
        const refused = yield* Effect.flip(idTokens.verifyHint(Redacted.value(theirs)))

        assert.strictEqual(verified.subject, "ada")
        assert.isTrue(Option.isNone(verified.session))
        assert.strictEqual(refused._tag, "InvalidRequest")
      }),
    )
  })

  describe("records", () => {
    provided.effect("are purged once they run out", () =>
      Effect.gen(function* () {
        const records = yield* Records
        const now = yield* DateTime.now
        yield* records.purge(DateTime.add(now, { hours: 2 }))
        const record = { table: "purged", value: 1, tags: ["x"] }
        yield* records.insert({ ...record, key: "a", expiresAt: DateTime.add(now, { hours: 1 }) })
        yield* records.insert({ ...record, key: "b", expiresAt: DateTime.add(now, { hours: 3 }) })
        const purged = yield* records.purge(DateTime.add(now, { hours: 2 }))
        const left = yield* records.tagged("purged", "x")

        assert.strictEqual(purged, 1)
        assert.deepStrictEqual(
          left.map(({ key }) => key),
          ["b"],
        )
      }),
    )

    provided.effect("change only from the version that was read", () =>
      Effect.gen(function* () {
        const records = yield* Records
        const address = { table: "t", key: "c" }
        const expiresAt = yield* DateTime.now
        yield* records.insert({ ...address, value: "one", tags: [], expiresAt })
        const won = yield* records.replace(address, 0, "two")
        const lost = yield* records.replace(address, 0, "three")
        const missing = yield* records.replace({ table: "t", key: "none" }, 0, "x")
        const found = yield* records.find(address)

        assert.deepStrictEqual([won, lost, missing], [true, false, false])
        assert.strictEqual(Option.getOrThrow(found).value, "two")
      }),
    )

    provided.effect("that a table cannot read are a defect, not an answer", () =>
      Effect.gen(function* () {
        const records = yield* Records
        const numbers = yield* Table.make("numbers", Schema.Finite)
        const expiresAt = yield* DateTime.now
        yield* records.insert({ table: "numbers", key: "a", value: "x", tags: [], expiresAt })
        const exit = yield* Effect.exit(numbers.find("a"))

        assert.isTrue(Exit.isFailure(exit) && Cause.hasDies(exit.cause))
      }),
    )

    provided.effect("that are missing cannot be changed", () =>
      Effect.gen(function* () {
        const numbers = yield* Table.make("numbers", Schema.Finite)
        const changed = yield* numbers.change("none", (value) => ({ value, result: value }))

        assert.isTrue(Option.isNone(changed))
      }),
    )
  })

  describe("the client registry", () => {
    provided.effect("can be kept in records", () =>
      Effect.gen(function* () {
        const table = yield* Table.make("clients", Client)
        const stored = yield* webClient("stored", secret)
        const expiresAt = yield* DateTime.now
        yield* table.insert(stored.id, stored, { expiresAt })
        const registry = yield* ClientRegistry
        const found = yield* registry.find(stored.id)
        const missing = yield* registry.find(ClientId.make("missing"))

        assert.deepStrictEqual(Option.getOrThrow(found), stored)
        assert.isTrue(Option.isNone(missing))
      }).pipe(Effect.provide(ClientRegistry.layerRecords)),
    )
  })
})

describe("registries", () => {
  it.effect("refuse the same name twice and keep their order", () =>
    Effect.gen(function* () {
      const registry = yield* Registry.make<number>("numbers")
      yield* registry.add("one", 1)
      yield* registry.add("two", 2)
      const exit = yield* Effect.exit(registry.add("one", 3))
      const names = yield* registry.names
      const all = yield* registry.all

      assert.isTrue(Exit.isFailure(exit) && Cause.hasDies(exit.cause))
      assert.deepStrictEqual(names, ["one", "two"])
      assert.deepStrictEqual(all, [1, 2])
    }),
  )
})

describe("the key store", () => {
  it.effect("keeps a key's own id and signs with it", () =>
    Effect.gen(function* () {
      const { privateKey } = yield* Jwk.generateKeyPair({ algorithm: "ES256", kid: "mine" })
      const Keys = KeyStore.layerStatic([{ algorithm: "ES256", privateKey }])

      yield* Effect.gen(function* () {
        const keys = yield* KeyStore
        const signing = yield* keys.signing("ES256")
        const missing = yield* Effect.flip(keys.signing("RS256"))
        const published = yield* keys.published
        const resolved = yield* keys.resolve({ algorithm: "ES256", kid: "mine" })

        assert.strictEqual(signing.kid, "mine")
        assert.strictEqual(missing.algorithm, "RS256")
        assert.strictEqual(published[0]?.kid, "mine")
        assert.strictEqual(resolved.kid, "mine")
      }).pipe(Effect.provide(Keys))
    }).pipe(Effect.provide(BunCrypto.layer)),
  )
})
