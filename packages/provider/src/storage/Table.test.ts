import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Cause, DateTime, Effect, Exit, Layer, Option, Schema } from "effect"
import * as Failing from "../testing/Failing.ts"
import { Records } from "./Records.ts"
import { Secrets } from "./Secrets.ts"
import * as Table from "./Table.ts"

const diesOn = <A, E>(read: Effect.Effect<A, E>) =>
  Effect.map(Effect.exit(read), (exit) => Exit.isFailure(exit) && Cause.hasDies(exit.cause))

const Live = Secrets.layer.pipe(
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provide(BunCrypto.layer),
)

const Note = Schema.Struct({ text: Schema.String, at: Schema.DateTimeUtc })

const at = DateTime.makeUnsafe(0)

const note = (text: string) => ({ text, at })

layer(Live)("a table", (it) => {
  it.effect("gives back what was put in it", () =>
    Effect.gen(function* () {
      const notes = yield* Table.make("notes", Note)
      const isNew = yield* notes.insert("a", note("one"), {})
      const again = yield* notes.insert("a", note("two"), {})
      const found = yield* notes.find("a")
      yield* notes.put("a", note("three"), { tags: ["kept"] })
      const tagged = yield* notes.tagged("kept")
      const removed = yield* notes.remove("a")
      const gone = yield* notes.find("a")

      assert.deepStrictEqual([isNew, again, removed], [true, false, true])
      assert.deepStrictEqual(found, Option.some(note("one")))
      assert.deepStrictEqual(tagged, [note("three")])
      assert.deepStrictEqual(gone, Option.none())
    }),
  )

  it.effect("keeps what it is given as JSON, under its own name, as long as it says", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const notes = yield* Table.make("letters", Note)
      yield* notes.insert("a", note("one"), { expiresAt: at })
      yield* notes.insert("b", note("two"), {})
      const stored = yield* records.find({ table: "letters", key: "a" })
      const purged = yield* records.purge(at)
      const left = yield* notes.find("b")

      assert.deepStrictEqual(Option.getOrThrow(stored).value, {
        text: "one",
        at: "1970-01-01T00:00:00.000Z",
      })
      assert.strictEqual(purged, 1)
      assert.isTrue(Option.isSome(left))
    }),
  )

  it.effect("changes what it has, and tells what was decided", () =>
    Effect.gen(function* () {
      const numbers = yield* Table.make("numbers", Schema.Finite)
      yield* numbers.insert("a", 1, {})
      const change = (key: string) =>
        numbers.change(key, (value) => ({ value: value + 1, result: `was ${value}` }))
      const first = yield* change("a")
      const missing = yield* change("b")
      const found = yield* numbers.find("a")

      assert.deepStrictEqual(first, Option.some("was 1"))
      assert.deepStrictEqual(missing, Option.none())
      assert.deepStrictEqual(found, Option.some(2))
    }),
  )

  it.effect("loses no change among many", () =>
    Effect.gen(function* () {
      const numbers = yield* Table.make("counts", Schema.Finite)
      yield* numbers.insert("a", 0, {})
      yield* Effect.forEach(
        Array.from({ length: 20 }),
        () => numbers.change("a", (value) => ({ value: value + 1, result: value })),
        { concurrency: "unbounded" },
      )

      assert.deepStrictEqual(yield* numbers.find("a"), Option.some(20))
    }),
  )

  it.effect("gives up on a change that never wins", () =>
    Effect.gen(function* () {
      const numbers = yield* Table.make("contested", Schema.Finite)
      yield* numbers.insert("a", 0, {})
      const error = yield* Effect.flip(
        Failing.during(
          "conflict",
          numbers.change("a", (value) => ({ value, result: value })),
        ),
      )

      assert.strictEqual(error._tag, "Contended")
      assert.deepInclude(error, { table: "contested" })
    }),
  )

  it.effect("does not answer with what it cannot read", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const numbers = yield* Table.make("odd", Schema.Finite)
      yield* records.insert({ table: "odd", key: "a", value: "x", tags: ["t"] })
      const died = yield* Effect.all([
        diesOn(numbers.find("a")),
        diesOn(numbers.tagged("t")),
        diesOn(numbers.change("a", (value) => ({ value, result: value }))),
      ])

      assert.deepStrictEqual(died, [true, true, true])
    }),
  )
})

layer(Live)("a table of secrets", (it) => {
  it.effect("is found by the secret and keeps only its hash", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const records = yield* Records
      const codes = yield* Table.makeSecret("codes", Schema.String)
      yield* codes.insert("the secret", "value", { expiresAt: at })
      const key = yield* secrets.hash("the secret")
      const found = yield* codes.find("the secret")
      const hashed = yield* records.find({ table: "codes", key })
      const plain = yield* records.find({ table: "codes", key: "the secret" })
      const removed = yield* codes.remove("the secret")
      const again = yield* codes.remove("the secret")

      assert.deepStrictEqual(found, Option.some("value"))
      assert.isTrue(Option.isSome(hashed))
      assert.isTrue(Option.isNone(plain))
      assert.deepStrictEqual([removed, again], [true, false])
    }),
  )
})
