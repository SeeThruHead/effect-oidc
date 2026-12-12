import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import * as Feature from "./Feature.ts"

const Numbers = Feature.slot<number>("Numbers")

const Words = Feature.slot<string>("Words")

const Named = Schema.Struct({
  slot: Schema.Literals(["Numbers", "Words"]),
  name: Schema.Literals(["a", "b", "c", "d", "e", "f"]),
})

const featureOf = ({ name, slot }: typeof Named.Type): Feature.Feature =>
  slot === "Numbers" ? Numbers.entry(name, name.length) : Words.entry(name, `the ${name}`)

const Features = Schema.Array(Named).check(Schema.isMaxLength(3))

const combined = (all: typeof Features.Type) => Feature.combineAll(all.map(featureOf))

const entriesOf = (feature: Feature.Feature) => ({
  numbers: Feature.entriesIn(feature, Numbers),
  words: Feature.entriesIn(feature, Words),
})

const meaning = (feature: Result.Result<Feature.Feature, Feature.DuplicateEntry>) =>
  Result.getOrUndefined(Result.map(feature, entriesOf))

const both = (
  one: Result.Result<Feature.Feature, Feature.DuplicateEntry>,
  other: Result.Result<Feature.Feature, Feature.DuplicateEntry>,
) =>
  Result.flatMap(one, (first) => Result.flatMap(other, (second) => Feature.combine(first, second)))

describe("a feature", () => {
  it.prop(
    "combines the same however the combining is grouped",
    [Features, Features, Features],
    ([a, b, c]) => {
      const [one, two, three] = [combined(a), combined(b), combined(c)]

      assert.deepStrictEqual(
        meaning(both(both(one, two), three)),
        meaning(both(one, both(two, three))),
      )
    },
  )

  it.prop("means the same in whatever order it is combined", [Features, Features], ([a, b]) => {
    const [one, two] = [combined(a), combined(b)]

    assert.deepStrictEqual(meaning(both(one, two)), meaning(both(two, one)))
  })

  it.prop("is unchanged by the empty one", [Features], ([a]) => {
    const one = combined(a)
    const nothing = Result.succeed(Feature.empty)

    assert.deepStrictEqual(meaning(both(one, nothing)), meaning(one))
    assert.deepStrictEqual(meaning(both(nothing, one)), meaning(one))
  })

  it.prop("has each name in a slot once, or is refused", [Features, Features], ([a, b]) => {
    const all = [...a, ...b].map(({ name, slot }) => `${slot} ${name}`)
    const result = both(combined(a), combined(b))

    assert.strictEqual(Result.isSuccess(result), new Set(all).size === all.length)
  })

  it("says which name is there twice, and where", () => {
    const result = Feature.combineAll([
      Numbers.entry("a", 1),
      Words.entry("a", "x"),
      Numbers.entry("a", 2),
    ])
    const error = Result.getOrThrow(Result.flip(result))

    assert.strictEqual(error._tag, "DuplicateEntry")
    assert.deepInclude(error, { slot: "Numbers", entry: "a" })
    assert.strictEqual(error.message, "Numbers has a already")
  })

  it("gives back what was put in a slot, by name", () => {
    const feature = Result.getOrThrow(
      Feature.combineAll([Numbers.entry("b", 2), Words.entry("z", "x"), Numbers.entry("a", 1)]),
    )

    assert.deepStrictEqual(entriesOf(feature), {
      numbers: [
        ["a", 1],
        ["b", 2],
      ],
      words: [["z", "x"]],
    })
  })

  it("keeps the order of what has a place, before what has none", () => {
    const all = [
      Numbers.entry("last", 0),
      Numbers.entry("second", 0, 1),
      Numbers.entry("beside", 0, 1),
      Numbers.entry("first", 0, 0),
      Numbers.entry("after", 0),
    ]
    const orders = [all, all.toReversed()].map((features) =>
      Feature.entriesIn(Result.getOrThrow(Feature.combineAll(features)), Numbers),
    )

    orders.map((entries) =>
      assert.deepStrictEqual(
        entries.map(([name]) => name),
        ["first", "beside", "second", "after", "last"],
      ),
    )
  })

  it("has nothing in a slot that nobody filled", () => {
    assert.deepStrictEqual(entriesOf(Feature.empty), { numbers: [], words: [] })
  })
})
