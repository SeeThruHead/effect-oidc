import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Ref, Schema } from "effect"
import { TestClock } from "effect/testing"
import * as Failing from "../testing/Failing.ts"
import * as Outbox from "./Outbox.ts"
import { Records } from "./Records.ts"
import { Secrets } from "./Secrets.ts"

type Try = readonly [seconds: number, letter: string]

class Carrier extends Context.Service<
  Carrier,
  {
    readonly tried: Ref.Ref<ReadonlyArray<Try>>
    readonly isClosed: Ref.Ref<boolean>
  }
>()("@effect-oidc/provider/storage/test/Carrier") {
  static readonly layer = Layer.effect(
    Carrier,
    Effect.gen(function* () {
      const tried = yield* Ref.make<ReadonlyArray<Try>>([])

      return Carrier.of({ tried, isClosed: yield* Ref.make(false) })
    }),
  )
}

const outboxNamed = Effect.fnUntraced(function* (name: string) {
  const { isClosed, tried } = yield* Carrier

  return yield* Outbox.make({
    name,
    payload: Schema.String,
    deliver: Effect.fnUntraced(function* (letter) {
      const now = yield* DateTime.now
      const tries: Try = [DateTime.toEpochMillis(now) / 1000, letter]
      yield* Ref.update(tried, (all) => [...all, tries])
      if (yield* Ref.get(isClosed)) return yield* Effect.fail("closed")
    }),
  })
})

const letters = Effect.gen(function* () {
  const { tried } = yield* Carrier

  return (yield* Ref.get(tried)).map(([, letter]) => letter)
})

const reset = Effect.gen(function* () {
  const { isClosed, tried } = yield* Carrier
  yield* Ref.set(tried, [])
  yield* Ref.set(isClosed, false)
  yield* TestClock.setTime(0)
})

const closed = Effect.flatMap(Carrier, ({ isClosed }) => Ref.set(isClosed, true))

const left = Effect.fnUntraced(function* (name: string) {
  const records = yield* Records
  const pending = yield* records.tagged(name, "pending")

  return pending.length
})

const Live = Layer.mergeAll(Secrets.layer, Carrier.layer).pipe(
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provide(BunCrypto.layer),
)

layer(Live)("an outbox", (it) => {
  it.effect("delivers once what was put in it", () =>
    Effect.gen(function* () {
      yield* reset
      const outbox = yield* outboxNamed("once")
      yield* outbox.add(["a", "b"])
      yield* outbox.drain
      yield* outbox.drain

      assert.sameMembers(yield* letters, ["a", "b"])
      assert.strictEqual(yield* left("once"), 0)
    }),
  )

  it.effect("delivers once whoever drains it", () =>
    Effect.gen(function* () {
      yield* reset
      const outbox = yield* outboxNamed("raced")
      yield* outbox.add(["a"])
      yield* Effect.all([outbox.drain, outbox.drain, outbox.drain], { concurrency: "unbounded" })

      assert.deepStrictEqual(yield* letters, ["a"])
    }),
  )

  it.effect("keeps what is not due yet", () =>
    Effect.gen(function* () {
      yield* reset
      const outbox = yield* outboxNamed("later")
      yield* outbox.add(["a"], DateTime.makeUnsafe(60_000))
      yield* outbox.drain
      const early = yield* letters
      yield* TestClock.adjust("59 seconds")
      yield* outbox.drain
      const almost = yield* letters
      yield* TestClock.adjust("1 second")
      yield* outbox.drain

      assert.deepStrictEqual([early, almost, yield* letters], [[], [], ["a"]])
    }),
  )

  it.effect("tries again, waiting twice as long each time, and gives up after eight", () =>
    Effect.gen(function* () {
      yield* reset
      const { tried } = yield* Carrier
      const outbox = yield* outboxNamed("stubborn")
      yield* closed
      yield* outbox.add(["a"])
      yield* Effect.forEach(Array.from({ length: 300 }), () =>
        Effect.andThen(outbox.drain, TestClock.adjust("15 seconds")),
      )
      const times = (yield* Ref.get(tried)).map(([seconds]) => seconds)

      assert.deepStrictEqual(times, [0, 30, 90, 210, 450, 930, 1890, 3810])
      assert.strictEqual(yield* left("stubborn"), 0)
    }),
  )

  it.effect("tries again what failed once", () =>
    Effect.gen(function* () {
      yield* reset
      const { isClosed } = yield* Carrier
      const outbox = yield* outboxNamed("again")
      yield* closed
      yield* outbox.add(["a"])
      yield* outbox.drain
      yield* Ref.set(isClosed, false)
      yield* TestClock.adjust("30 seconds")
      yield* outbox.drain

      assert.deepStrictEqual(yield* letters, ["a", "a"])
      assert.strictEqual(yield* left("again"), 0)
    }),
  )

  it.effect("drops what nobody could deliver for two days", () =>
    Effect.gen(function* () {
      yield* reset
      const records = yield* Records
      const outbox = yield* outboxNamed("old")
      yield* outbox.add(["a"])
      const early = yield* records.purge(DateTime.makeUnsafe(2 * 86_400_000 - 1))
      const late = yield* records.purge(DateTime.makeUnsafe(2 * 86_400_000))

      assert.deepStrictEqual([early, late], [0, 1])
    }),
  )

  it.effect("says so when its records are down", () =>
    Effect.gen(function* () {
      yield* reset
      const outbox = yield* outboxNamed("down")
      const adding = yield* Effect.flip(Failing.during("insert down", outbox.add(["a"])))
      const draining = yield* Effect.flip(Failing.during("tagged down", outbox.drain))

      assert.deepStrictEqual(
        [adding._tag, draining._tag],
        ["OutboxUnavailable", "OutboxUnavailable"],
      )
    }),
  )

  it.effect("that was started delivers at once, and what was left, and outlives its records", () =>
    Effect.gen(function* () {
      yield* reset
      const outbox = yield* outboxNamed("started")
      yield* outbox.add(["before"])
      yield* outbox.start
      yield* TestClock.adjust("1 second")
      const first = yield* letters
      yield* outbox.add(["after"])
      yield* TestClock.adjust("1 second")
      const second = yield* letters
      yield* Failing.during("tagged started", TestClock.adjust("40 seconds"))
      yield* outbox.add(["last"], DateTime.makeUnsafe(60_000))
      yield* TestClock.adjust("60 seconds")

      assert.deepStrictEqual(first, ["before"])
      assert.deepStrictEqual(second, ["before", "after"])
      assert.deepStrictEqual(yield* letters, ["before", "after", "last"])
    }).pipe(Effect.scoped),
  )
})
