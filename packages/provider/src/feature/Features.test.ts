import { assert, describe, it, layer } from "@effect/vitest"
import { Context, Effect, Layer, Option, Scheduler } from "effect"
import * as Feature from "./Feature.ts"
import * as Features from "./Features.ts"

const Numbers = Feature.slot<number>("Numbers")

const Words = Feature.slot<string>("Words")

class Counting extends Context.Service<Counting, Feature.Feature>()("Counting") {
  static readonly layer = Features.layer(
    Counting,
    Effect.succeed([Numbers.entry("one", 1), Words.entry("one", "un")]),
  )
}

class Doubling extends Context.Service<Doubling, Feature.Feature>()("Doubling") {
  static readonly layer = Features.layer(
    Doubling,
    Effect.map(Counting, () => [Numbers.entry("two", 2)]),
  )
}

const many = Array.from({ length: 200 }, (_, index) => `n${String(index).padStart(3, "0")}`)

describe("features", () => {
  it.effect("that are added at once are all kept, however the fibers take turns", () =>
    Effect.gen(function* () {
      yield* Effect.forEach(many, (name, index) => Features.add([Numbers.entry(name, index)]), {
        concurrency: "unbounded",
      }).pipe(Effect.provideService(Scheduler.MaxOpsBeforeYield, 1))
      const numbers = yield* Features.view(Numbers)

      assert.deepStrictEqual(yield* numbers.names, many)
    }).pipe(Effect.provide(Features.Features.layer)),
  )

  it.effect("are read in the same order whatever was built first", () =>
    Effect.gen(function* () {
      yield* Features.add([Numbers.entry("b", 2)])
      yield* Features.add([Numbers.entry("a", 1)])
      const numbers = yield* Features.view(Numbers)

      assert.deepStrictEqual(yield* numbers.names, ["a", "b"])
      assert.deepStrictEqual(yield* numbers.all, [1, 2])
      assert.deepStrictEqual(yield* numbers.find("b"), Option.some(2))
      assert.deepStrictEqual(yield* numbers.find("c"), Option.none())
    }).pipe(Effect.provide(Features.Features.layer)),
  )

  it.effect("are added whole or not at all", () =>
    Effect.gen(function* () {
      yield* Features.add([Numbers.entry("taken", 1)])
      const error = yield* Effect.flip(
        Features.add([Words.entry("new", "x"), Numbers.entry("taken", 2)]),
      )
      const words = yield* Features.view(Words)

      assert.strictEqual(error._tag, "DuplicateEntry")
      assert.deepStrictEqual(yield* words.all, [])
    }).pipe(Effect.provide(Features.Features.layer)),
  )

  it.effect("that name something twice are refused before anything is kept", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        Features.add([Numbers.entry("same", 1), Numbers.entry("same", 2)]),
      )
      const numbers = yield* Features.view(Numbers)

      assert.strictEqual(error._tag, "DuplicateEntry")
      assert.deepStrictEqual(yield* numbers.all, [])
    }).pipe(Effect.provide(Features.Features.layer)),
  )

  it.effect("cannot be added to a slot that was read, but can be to another", () =>
    Effect.gen(function* () {
      const numbers = yield* Features.view(Numbers)
      yield* Features.add([Numbers.entry("early", 1)])
      const before = yield* numbers.all
      const error = yield* Effect.flip(Features.add([Numbers.entry("late", 2)]))
      const other = yield* Features.add([Words.entry("late", "x")])

      assert.deepStrictEqual(before, [1])
      assert.strictEqual(error._tag, "AddedTooLate")
      assert.deepInclude(error, { slot: "Numbers", entry: "late" })
      assert.strictEqual(error.message, "Numbers was read before late was added")
      assert.deepStrictEqual(Feature.entriesIn(other, Words), [["late", "x"]])
      assert.deepStrictEqual(yield* numbers.all, [1])
    }).pipe(Effect.provide(Features.Features.layer)),
  )
})

layer(
  Doubling.layer.pipe(
    Layer.provideMerge(Counting.layer),
    Layer.provideMerge(Features.Features.layer),
  ),
)("a feature's layer", (test) => {
  test.effect("adds what it describes, and gives the description", () =>
    Effect.gen(function* () {
      const counting = yield* Counting
      const numbers = yield* Features.view(Numbers)

      assert.deepStrictEqual(Feature.entriesIn(counting, Numbers), [["one", 1]])
      assert.deepStrictEqual(yield* numbers.names, ["one", "two"])
    }),
  )
})

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false

describe("a feature that relies on another", () => {
  it("needs it in its type", () => {
    const needs: Same<Layer.Services<typeof Doubling.layer>, Counting | Features.Features> = true
    const gives: Same<Layer.Success<typeof Doubling.layer>, Doubling> = true
    const isMet: Same<Layer.Services<ReturnType<typeof met>>, Features.Features> = true

    assert.deepStrictEqual([needs, gives, isMet], [true, true, true])
  })
})

const met = () => Doubling.layer.pipe(Layer.provide(Counting.layer))
