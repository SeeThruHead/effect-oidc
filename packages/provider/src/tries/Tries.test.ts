import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { Records } from "../storage/Records.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "../testing/Failing.ts"
import { limitsFor, Tries } from "./Tries.ts"

const Live = Tries.layer.pipe(
  Layer.provide(Secrets.layer),
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provide(BunCrypto.layer),
)

const tryFrom = Effect.fnUntraced(function* (address: string | undefined, account: string) {
  const tries = yield* Tries

  return yield* tries.allows(limitsFor({ address: Option.fromUndefinedOr(address), account }))
})

const allowedOf = Effect.fnUntraced(function* (
  count: number,
  addressAt: (index: number) => string | undefined,
  accountAt: (index: number) => string,
) {
  const all = yield* Effect.forEach(Array.from({ length: count }), (_, index) =>
    tryFrom(addressAt(index), accountAt(index)),
  )

  return all.filter((isAllowed) => isAllowed).length
})

layer(Live)("tries", (it) => {
  it.effect("are ten for one account from one address, and no bar to another address", () =>
    Effect.gen(function* () {
      const same = yield* allowedOf(
        12,
        () => "192.0.2.1",
        () => "ada",
      )
      const elsewhere = yield* tryFrom("192.0.2.2", "ada")
      const another = yield* tryFrom("192.0.2.1", "bob")

      assert.strictEqual(same, 10)
      assert.isTrue(elsewhere && another)
    }),
  )

  it.effect("are sixty from one address, whoever they are for", () =>
    Effect.gen(function* () {
      const all = yield* allowedOf(
        65,
        () => "192.0.2.10",
        (index) => `person-${index}`,
      )

      assert.strictEqual(all, 60)
    }),
  )

  it.effect("are two hundred for one account, wherever they are from", () =>
    Effect.gen(function* () {
      const all = yield* allowedOf(
        205,
        (index) => `198.51.100.${index}`,
        () => "eve",
      )

      assert.strictEqual(all, 200)
    }),
  )

  it.effect("from one IPv6 home are from one address", () =>
    Effect.gen(function* () {
      const all = yield* allowedOf(
        12,
        (index) => `2001:db8:1:2:${index + 1}::1`,
        () => "six",
      )
      const next = yield* tryFrom("2001:db8:1:3::1", "six")

      assert.strictEqual(all, 10)
      assert.isTrue(next)
    }),
  )

  it.effect("from nobody knows where are ten for one account", () =>
    Effect.gen(function* () {
      const all = yield* allowedOf(
        12,
        () => undefined,
        () => "lost",
      )
      const known = yield* tryFrom("192.0.2.30", "lost")

      assert.strictEqual(all, 10)
      assert.isTrue(known)
    }),
  )

  it.effect("that arrive together are counted one by one", () =>
    Effect.gen(function* () {
      const all = yield* Effect.forEach(
        Array.from({ length: 20 }),
        () => tryFrom("192.0.2.40", "race"),
        { concurrency: "unbounded" },
      )

      assert.strictEqual(all.filter((isAllowed) => isAllowed).length, 10)
    }),
  )

  it.effect("start again after their time, and are kept no longer", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const tries = yield* Tries
      const limit = { name: "long", most: 1, within: Duration.hours(1) }
      yield* allowedOf(
        12,
        () => "192.0.2.50",
        () => "later",
      )
      const first = yield* tries.allows([limit])
      yield* TestClock.adjust("5 minutes")
      const again = yield* tryFrom("192.0.2.50", "later")
      const second = yield* tries.allows([limit])
      yield* TestClock.adjust("1 hour")
      const third = yield* tries.allows([limit])
      yield* TestClock.adjust("1 hour")
      yield* records.purge(yield* DateTime.now)
      const left = yield* records.purge(DateTime.makeUnsafe(8_640_000_000_000))

      assert.deepStrictEqual([again, first, second, third], [true, true, false, true])
      assert.strictEqual(left, 0)
    }),
  )

  it.effect("are not allowed while they cannot be counted", () =>
    Effect.gen(function* () {
      const down = yield* Effect.flip(Failing.during("insert tries", tryFrom("192.0.2.60", "down")))
      const contended = yield* Effect.flip(
        Failing.during("conflict", tryFrom("192.0.2.60", "down")),
      )

      assert.deepStrictEqual(
        [down, contended].map(({ _tag }) => _tag),
        ["TriesUnavailable", "TriesUnavailable"],
      )
    }),
  )
})
