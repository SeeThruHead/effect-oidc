import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { Scope } from "../identifier/Ids.ts"
import { spaceDelimited, words } from "./SpaceDelimited.ts"

const Scopes = spaceDelimited(Scope)

describe("words", () => {
  it.each([
    ["", []],
    ["  ", []],
    ["a", ["a"]],
    [" a  b a ", ["a", "b"]],
  ] as const)("of %o are %o", (text, expected) => {
    assert.deepStrictEqual(words(text), expected)
  })
})

describe("text of things between spaces", () => {
  it.effect.prop(
    "is read as it was written",
    [Schema.Array(Scope)],
    Effect.fn(function* ([scopes]) {
      const text = yield* Schema.encodeEffect(Scopes)(scopes)
      const read = yield* Schema.decodeEffect(Scopes)(text)

      assert.deepStrictEqual(read, [...new Set(scopes)])
    }),
  )

  it.effect("is refused when a thing in it is not one", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(Schema.decodeEffect(Scopes)('openid "quoted"'))

      assert.strictEqual(error._tag, "SchemaError")
    }),
  )
})
