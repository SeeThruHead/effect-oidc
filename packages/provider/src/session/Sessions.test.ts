import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { AccountId, SessionToken } from "../identifier/Ids.ts"
import { Records } from "../storage/Records.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "../testing/Failing.ts"
import { ada, issuer } from "../testing/Samples.ts"
import { Sessions } from "./Sessions.ts"

const Live = Sessions.layer.pipe(
  Layer.provide(ProviderConfig.layer({ issuer, lifetimes: { session: Duration.hours(1) } })),
  Layer.provide(Secrets.layer),
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provide(BunCrypto.layer),
)

const started = Effect.fnUntraced(function* (account = ada.id) {
  const sessions = yield* Sessions
  const at = yield* DateTime.now

  return yield* sessions.start({ account, at })
})

layer(Live)("a session", (it) => {
  it.effect("is found by its token while it lasts", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const { session, token } = yield* started()
      const found = yield* sessions.find(token)
      const unknown = yield* sessions.find(SessionToken.make("a".repeat(43)))
      yield* TestClock.adjust("59 minutes")
      const almost = yield* sessions.find(token)
      yield* TestClock.adjust("1 minute")
      const over = yield* sessions.find(token)

      assert.deepStrictEqual(found, Option.some(session))
      assert.deepStrictEqual(almost, Option.some(session))
      assert.deepStrictEqual([unknown, over], [Option.none(), Option.none()])
    }),
  )

  it.effect("is listed for its account until it ends or runs out", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const bob = AccountId.make("bob")
      const first = yield* started(bob)
      const second = yield* started(bob)
      yield* started(AccountId.make("eve"))
      const both = yield* sessions.ofAccount(bob)
      yield* sessions.end(first.session)
      const one = yield* sessions.ofAccount(bob)
      const ended = yield* sessions.find(first.token)
      yield* TestClock.adjust("1 hour")

      assert.sameDeepMembers([...both], [first.session, second.session])
      assert.deepStrictEqual(one, [second.session])
      assert.deepStrictEqual(ended, Option.none())
      assert.deepStrictEqual(yield* sessions.ofAccount(bob), [])
    }),
  )

  it.effect("is kept without its token, and no longer than it lasts", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const { session, token } = yield* started()
      const kept = yield* records.find({ table: "sessions", key: session.token })
      yield* records.purge(session.expiresAt)
      const purged = yield* records.find({ table: "sessions", key: session.token })

      assert.notInclude(String(Object.values(Option.getOrThrow(kept).value ?? {})), token)
      assert.notStrictEqual(String(session.token), String(token))
      assert.deepStrictEqual(purged, Option.none())
    }),
  )

  it.effect("is unavailable while its records are down", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const { session, token } = yield* started()
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("insert sessions", started())),
        Effect.flip(Failing.during("find sessions", sessions.find(token))),
        Effect.flip(Failing.during("remove sessions", sessions.end(session))),
        Effect.flip(Failing.during("tagged sessions", sessions.ofAccount(ada.id))),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "SessionsUnavailable"))
    }),
  )
})
