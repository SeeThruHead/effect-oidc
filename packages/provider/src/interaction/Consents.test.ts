import { assert, layer } from "@effect/vitest"
import { Duration, Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { AccountId, ClientId } from "../identifier/Ids.ts"
import { Records } from "../storage/Records.ts"
import * as Failing from "../testing/Failing.ts"
import { ada, issuer, scopesNamed } from "../testing/Samples.ts"
import { Consents } from "./Consents.ts"

const Live = Consents.layer.pipe(
  Layer.provide(ProviderConfig.layer({ issuer, lifetimes: { consent: Duration.days(1) } })),
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
)

const pair = (client: string, account: string = ada.id) => ({
  account: AccountId.make(account),
  client: ClientId.make(client),
})

layer(Live)("a consent", (it) => {
  it.effect("adds up, and can be withdrawn", () =>
    Effect.gen(function* () {
      const consents = yield* Consents
      const before = yield* consents.granted(pair("web"))
      yield* consents.grant(pair("web"), scopesNamed("openid email"))
      yield* consents.grant(pair("web"), scopesNamed("email profile"))
      const granted = yield* consents.granted(pair("web"))
      yield* consents.withdraw(pair("web"))
      const withdrawn = yield* consents.granted(pair("web"))

      assert.deepStrictEqual(before, [])
      assert.deepStrictEqual(granted, scopesNamed("openid email profile"))
      assert.deepStrictEqual(withdrawn, [])
    }),
  )

  it.effect("is for one client and one person", () =>
    Effect.gen(function* () {
      const consents = yield* Consents
      yield* consents.grant(pair("one"), scopesNamed("openid"))

      assert.deepStrictEqual(yield* consents.granted(pair("two")), [])
      assert.deepStrictEqual(yield* consents.granted(pair("one", "bob")), [])
    }),
  )

  it.effect("runs out, counted from the last time it was given", () =>
    Effect.gen(function* () {
      const consents = yield* Consents
      const records = yield* Records
      yield* consents.grant(pair("timed"), scopesNamed("openid"))
      yield* TestClock.adjust("23 hours")
      yield* consents.grant(pair("timed"), scopesNamed("email"))
      yield* TestClock.adjust("23 hours")
      const still = yield* consents.granted(pair("timed"))
      yield* TestClock.adjust("1 hour")
      const over = yield* consents.granted(pair("timed"))
      const ofAda = yield* records.tagged("consents", "account:ada")

      assert.deepStrictEqual(still, scopesNamed("openid email"))
      assert.deepStrictEqual(over, [])
      assert.isNotEmpty(ofAda)
    }),
  )

  it.effect("is unavailable while its records are down", () =>
    Effect.gen(function* () {
      const consents = yield* Consents
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("find consents", consents.granted(pair("web")))),
        Effect.flip(Failing.during("insert consents", consents.grant(pair("web"), []))),
        Effect.flip(Failing.during("remove consents", consents.withdraw(pair("web")))),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "ConsentsUnavailable"))
    }),
  )
})
