import { assert, describe, it, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import * as Failing from "../testing/Failing.ts"
import { Records } from "./Records.ts"
import { contract } from "./testing/Contract.ts"

describe("records in memory", () => {
  layer(Records.layerMemory)((test) => contract(test.effect))
})

const row = (key: string, hours: number) => ({
  table: "things",
  key,
  value: key,
  tags: ["all"],
  expiresAt: DateTime.add(DateTime.makeUnsafe(0), { hours }),
})

const keysLeft = Effect.gen(function* () {
  const records = yield* Records
  const left = yield* records.tagged("things", "all")

  return left.map(({ key }) => key).toSorted()
})

describe("purging", () => {
  it.effect("drops what has run out, over and over, whatever fails meanwhile", () =>
    Effect.gen(function* () {
      const records = yield* Records
      yield* Effect.forEach([row("a", 1), row("b", 3), row("c", 9)], records.insert)
      yield* TestClock.adjust("2 hours")
      const afterOne = yield* keysLeft
      yield* Failing.during("purge", TestClock.adjust("2 hours"))
      const whileDown = yield* keysLeft
      yield* TestClock.adjust("2 hours")
      const after = yield* keysLeft

      assert.deepStrictEqual(afterOne, ["b", "c"])
      assert.deepStrictEqual(whileDown, ["b", "c"])
      assert.deepStrictEqual(after, ["c"])
    }).pipe(
      Effect.provide(
        Records.layerPurge(Duration.hours(1)).pipe(
          Layer.provideMerge(Failing.records),
          Layer.provideMerge(Failing.Faults.layer),
        ),
      ),
    ),
  )

  it.effect("does not touch what is missing", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const found = yield* records.find({ table: "things", key: "a" })

      assert.deepStrictEqual(found, Option.none())
    }).pipe(Effect.provide(Records.layerMemory)),
  )
})
