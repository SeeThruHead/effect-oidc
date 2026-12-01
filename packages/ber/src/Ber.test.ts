import { assert, describe, it } from "@effect/vitest"
import { Effect, Option, Schema } from "effect"
import * as Ber from "./Ber.ts"

const bytes = (...values: ReadonlyArray<number>): Uint8Array => Uint8Array.from(values)

const Whole = Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: Number.MAX_SAFE_INTEGER }))

const Content = Schema.Uint8Array.check(Schema.isMaxLength(600))

const reasonOf = <A, R>(effect: Effect.Effect<A, Ber.BerInvalid, R>) =>
  Effect.map(Effect.flip(effect), ({ reason }) => reason)

describe("writing", () => {
  it("gives a short value one byte of length", () => {
    assert.deepStrictEqual(Ber.element(0x04, bytes(1), bytes(2, 3)), bytes(0x04, 3, 1, 2, 3))
    assert.deepStrictEqual(Ber.element(0x04, new Uint8Array(127)).slice(0, 2), bytes(0x04, 127))
  })

  it("gives a long value a length that says how long it is", () => {
    const longer = Ber.element(0x04, new Uint8Array(128))
    const longest = Ber.element(0x04, new Uint8Array(256))

    assert.deepStrictEqual(longer.slice(0, 3), bytes(0x04, 0x81, 128))
    assert.deepStrictEqual(longest.slice(0, 4), bytes(0x04, 0x82, 1, 0))
  })

  it("keeps a whole number positive", () => {
    assert.deepStrictEqual(Ber.integer(127), bytes(0x02, 1, 127))
    assert.deepStrictEqual(Ber.integer(128), bytes(0x02, 2, 0, 128))
    assert.deepStrictEqual(Ber.integer(256), bytes(0x02, 2, 1, 0))
    assert.deepStrictEqual(Ber.enumerated(2), bytes(0x0a, 1, 2))
  })

  it("writes text, octets, sequences and no", () => {
    assert.deepStrictEqual(Ber.text("é"), bytes(0x04, 2, 0xc3, 0xa9))
    assert.deepStrictEqual(Ber.text("a", 0x80), bytes(0x80, 1, 97))
    assert.deepStrictEqual(Ber.octets(bytes(9)), bytes(0x04, 1, 9))
    assert.deepStrictEqual(Ber.sequence(Ber.no), bytes(0x30, 3, 0x01, 1, 0))
  })
})

describe("reading", () => {
  it.effect.prop(
    "gives back every value that was written",
    [Content, Content],
    Effect.fn(function* ([one, other]) {
      const read = yield* Ber.readAll(Ber.join([Ber.octets(one), Ber.octets(other, 0x80)]))

      assert.deepStrictEqual(read, [
        { tag: 0x04, content: one },
        { tag: 0x80, content: other },
      ])
    }),
  )

  it.effect.prop(
    "gives back every number that was written",
    [Whole],
    Effect.fn(function* ([value]) {
      const [found] = yield* Ber.readAll(Ber.integer(value))
      const content = yield* Ber.expect(found, Ber.tags.integer)

      assert.strictEqual(Ber.numberIn(content), value)
    }),
  )

  it.effect.prop(
    "waits for the rest of a value",
    [Content],
    Effect.fn(function* ([content]) {
      const whole = Ber.octets(content)
      const part = yield* Ber.readFirst(whole.subarray(0, -1))
      const read = yield* Ber.readFirst(whole)

      assert.isTrue(Option.isNone(part))
      assert.isTrue(Option.isSome(read))
    }),
  )

  it.effect("waits for a length that has not all arrived", () =>
    Effect.gen(function* () {
      const none = yield* Ber.readFirst(bytes())
      const tag = yield* Ber.readFirst(bytes(0x04))
      const part = yield* Ber.readFirst(bytes(0x04, 0x82, 1))

      assert.deepStrictEqual([none, tag, part].map(Option.isNone), [true, true, true])
    }),
  )

  it.effect("leaves what comes after the first value", () =>
    Effect.gen(function* () {
      const read = yield* Ber.readFirst(bytes(0x04, 1, 7, 9, 9))

      assert.deepStrictEqual(Option.getOrThrow(read).rest, bytes(9, 9))
    }),
  )

  it.effect.each([
    ["a length of no size", bytes(0x04, 0x80), "a length is not supported"],
    ["a length of five bytes", bytes(0x04, 0x85, 0, 0, 0, 0, 1), "a length is not supported"],
    ["a byte over 16 MiB", bytes(0x04, 0x84, 1, 0, 0, 1), "a value is too long"],
    ["a value cut short", bytes(0x04, 2, 1), "it ends too early"],
  ] as const)(
    "refuses %s",
    Effect.fn(function* ([, input, reason]) {
      const found = yield* reasonOf(Ber.readAll(input))

      assert.strictEqual(found, reason)
    }),
  )

  it.effect("takes a length of four bytes, up to 16 MiB", () =>
    Effect.gen(function* () {
      const longest = yield* Ber.readFirst(bytes(0x04, 0x84, 1, 0, 0, 0))
      const padded = yield* Ber.readAll(bytes(0x04, 0x84, 0, 0, 0, 1, 5))

      assert.isTrue(Option.isNone(longest))
      assert.deepStrictEqual(padded, [{ tag: 0x04, content: bytes(5) }])
    }),
  )
})

describe("a value that was read", () => {
  it.effect("is taken only when it is of the kind expected", () =>
    Effect.gen(function* () {
      const text: Ber.Element = { tag: Ber.tags.octets, content: bytes(97) }
      const content = yield* Ber.expect(text, Ber.tags.octets)
      const other = yield* reasonOf(Ber.expect(text, Ber.tags.integer))
      const none = yield* reasonOf(Ber.expect(undefined, Ber.tags.integer))

      assert.strictEqual(Ber.textIn(content), "a")
      assert.deepStrictEqual(
        [other, none],
        ["an unexpected kind of value", "an unexpected kind of value"],
      )
    }),
  )

  it("has no content when it is missing", () => {
    assert.deepStrictEqual(Ber.contentOf({ tag: 1, content: bytes(1) }), bytes(1))
    assert.deepStrictEqual(Ber.contentOf(undefined), bytes())
  })
})
