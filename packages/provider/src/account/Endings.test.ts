import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { AccountId, SessionId } from "../identifier/Ids.ts"
import * as Failing from "../testing/Failing.ts"
import { ada, aSession } from "../testing/Samples.ts"
import { Endings } from "./Endings.ts"

const Live = Endings.layer.pipe(
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provide(BunCrypto.layer),
)

const another = SessionId.make("01890a5d-ac96-774b-bcce-b302099a8057")

const never = { times: 0, sessions: {} }

layer(Live)("what has ended for an account", (it) => {
  it.effect("is nothing at first", () =>
    Effect.gen(function* () {
      const endings = yield* Endings

      assert.deepStrictEqual(yield* endings.of(AccountId.make("new")), never)
    }),
  )

  it.effect("counts each time everything does, and is another account's business", () =>
    Effect.gen(function* () {
      const endings = yield* Endings
      const bob = AccountId.make("bob")
      const first = yield* endings.endAccount(bob)
      const second = yield* endings.endAccount(bob)

      assert.deepStrictEqual([first.times, second.times], [1, 2])
      assert.deepStrictEqual(yield* endings.of(bob), second)
      assert.deepStrictEqual(yield* endings.of(AccountId.make("eve")), never)
    }),
  )

  it.effect("counts every one of those that overlap", () =>
    Effect.gen(function* () {
      const endings = yield* Endings
      const carol = AccountId.make("carol")
      const all = yield* Effect.forEach(
        Array.from({ length: 20 }),
        () => endings.endAccount(carol),
        { concurrency: "unbounded" },
      )

      assert.strictEqual(new Set(all.map(({ times }) => times)).size, 20)
      assert.strictEqual((yield* endings.of(carol)).times, 20)
    }),
  )

  it.effect("names a session until then, and forgets it when everything ends", () =>
    Effect.gen(function* () {
      const endings = yield* Endings
      const dan = AccountId.make("dan")
      const now = yield* DateTime.now
      const until = DateTime.addDuration(now, Duration.minutes(1))
      yield* endings.endSession({ account: dan, session: aSession, until })
      const one = yield* endings.of(dan)
      yield* TestClock.adjust("59 seconds")
      const later = DateTime.addDuration(now, Duration.hours(1))
      yield* endings.endSession({ account: dan, session: another, until: later })
      const two = yield* endings.of(dan)
      yield* TestClock.adjust("1 second")
      yield* endings.endSession({ account: dan, session: another, until: later })
      const left = yield* endings.of(dan)
      const all = yield* endings.endAccount(dan)

      assert.deepStrictEqual(one, { times: 0, sessions: { [aSession]: until } })
      assert.sameMembers(Object.keys(two.sessions), [aSession, another])
      assert.deepStrictEqual(Object.keys(left.sessions), [another])
      assert.deepStrictEqual(all, { times: 1, sessions: {} })
    }),
  )

  it.effect("is unavailable while its records are down", () =>
    Effect.gen(function* () {
      const endings = yield* Endings
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("find endings", endings.of(ada.id))),
        Effect.flip(Failing.during("insert endings", endings.endAccount(ada.id))),
        Effect.flip(Failing.during("conflict", endings.endAccount(ada.id))),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "EndingsUnavailable"))
    }),
  )
})
