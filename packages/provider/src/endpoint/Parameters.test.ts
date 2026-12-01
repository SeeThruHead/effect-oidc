import { assert, describe, it } from "@effect/vitest"
import { Effect, Exit, Schema } from "effect"
import * as Parameters from "./Parameters.ts"

const urlSafe = (length: number) =>
  Schema.String.check(Schema.isPattern(new RegExp(`^[A-Za-z0-9_-]{${length}}$`)))

describe("parameters", () => {
  const pairs = Schema.Array(Schema.Tuple([urlSafe(1), Schema.String]))

  it.effect.prop(
    "a set is refused exactly when a name repeats, and empty values are dropped",
    [pairs],
    Effect.fnUntraced(function* ([given]) {
      const exit = yield* Effect.exit(Parameters.fromPairs(given))
      const repeats = new Set(given.map(([key]) => key)).size < given.length

      assert.strictEqual(Exit.isFailure(exit), repeats)
      if (Exit.isSuccess(exit))
        assert.sameMembers(
          Object.keys(exit.value),
          given.filter(([, value]) => value !== "").map(([key]) => key),
        )
    }),
  )

  it.effect.prop(
    "a description never carries a character OAuth forbids",
    [Schema.String],
    Effect.fnUntraced(function* ([text]) {
      const parameters = yield* Parameters.fromPairs([["n", `x${text}`]])
      const error = yield* Effect.flip(
        Parameters.decode(Schema.Struct({ n: Schema.Literal("never") }))(parameters),
      )

      assert.match(error.description, /^[\x20-\x21\x23-\x5b\x5d-\x7e]*$/)
    }),
  )
})

describe("a parameter that may repeat", () => {
  it.effect.each(["resource", "audience"])(
    "%s is joined by spaces",
    Effect.fn(function* (name) {
      const parameters = yield* Parameters.fromPairs([
        [name, "a"],
        [name, ""],
        [name, "b"],
      ])

      assert.deepStrictEqual({ ...parameters }, { [name]: "a b" })
      assert.isTrue(Parameters.isRepeatable(name))
    }),
  )

  it.effect("is no other, and the refusal names it", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        Parameters.fromPairs([
          ["scope", "a"],
          ["state", "b"],
          ["scope", "c"],
          ["state", "d"],
        ]),
      )

      assert.strictEqual(error.description, "repeated parameter: scope, state")
      assert.isFalse(Parameters.isRepeatable("scope"))
    }),
  )
})

describe("decoding", () => {
  const decode = Parameters.decode(Schema.Struct({ code: Schema.String }))

  it.effect("gives what the schema describes", () =>
    Effect.gen(function* () {
      const parameters = yield* Parameters.fromPairs([
        ["code", "c"],
        ["other", "o"],
      ])
      const decoded = yield* decode(parameters)

      assert.deepStrictEqual(decoded, { code: "c" })
    }),
  )

  it.effect("says at most so much of what is wrong, on one line", () =>
    Effect.gen(function* () {
      const names = Array.from({ length: 50 }, (_, index) => `parameter_number_${index}`)
      const schema = Schema.Struct(
        Object.fromEntries(names.map((name) => [name, Schema.Literal("never")])),
      )
      const parameters = yield* Parameters.fromPairs(names.map((name) => [name, '"""""é\n']))
      const error = yield* Effect.flip(Parameters.decode(schema)(parameters))

      assert.isAtMost(error.description.length, 300)
      assert.isNotEmpty(error.description)
      assert.notMatch(error.description, / {4}/)
    }),
  )
})
