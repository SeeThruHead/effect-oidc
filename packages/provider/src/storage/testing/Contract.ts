import { assert } from "@effect/vitest"
import { DateTime, Effect, Option, type Schema } from "effect"
import { Records, type RecordsError } from "../Records.ts"

export type Declare = (
  name: string,
  test: () => Effect.Effect<void, RecordsError, Records>,
) => unknown

const at = (hours: number) => DateTime.add(DateTime.makeUnsafe(0), { hours })

const record = (key: string, value: Schema.Json, tags: ReadonlyArray<string> = []) => ({
  table: "things",
  key,
  value,
  tags,
  expiresAt: at(1),
})

const cases: Readonly<Record<string, Effect.Effect<void, RecordsError, Records>>> = {
  "are found as they were written, and only where they were written": Effect.gen(function* () {
    const records = yield* Records
    const value = { text: "é\"'", list: [1, null, true], nested: { deep: {} } }
    const inserted = yield* records.insert(record("a", value))
    const found = yield* records.find({ table: "things", key: "a" })
    const elsewhere = yield* records.find({ table: "others", key: "a" })

    assert.isTrue(inserted)
    assert.deepStrictEqual(Option.getOrThrow(found), { key: "a", value, version: 0 })
    assert.isTrue(Option.isNone(elsewhere))
  }),

  "are inserted once and replaced by put": Effect.gen(function* () {
    const records = yield* Records
    const address = { table: "things", key: "b" }
    const first = yield* records.insert(record("b", 1, ["old"]))
    const second = yield* records.insert(record("b", 2))
    yield* records.put(record("b", 3, ["new"]))
    yield* records.put(record("b2", 4))
    const found = yield* records.find(address)
    const old = yield* records.tagged("things", "old")
    const fresh = yield* records.tagged("things", "new")

    assert.deepStrictEqual([first, second], [true, false])
    assert.deepStrictEqual(Option.getOrThrow(found), { key: "b", value: 3, version: 1 })
    assert.deepStrictEqual(old, [])
    assert.deepStrictEqual(
      fresh.map(({ key }) => key),
      ["b"],
    )
  }),

  "change only from the version that was read": Effect.gen(function* () {
    const records = yield* Records
    const address = { table: "things", key: "c" }
    yield* records.insert(record("c", "one"))
    const won = yield* records.replace(address, 0, "two")
    const lost = yield* records.replace(address, 0, "three")
    const missing = yield* records.replace({ table: "things", key: "none" }, 0, "x")
    const found = yield* records.find(address)

    assert.deepStrictEqual([won, lost, missing], [true, false, false])
    assert.deepStrictEqual(Option.getOrThrow(found), { key: "c", value: "two", version: 1 })
  }),

  "have one winner of a race for one version": Effect.gen(function* () {
    const records = yield* Records
    yield* records.insert(record("race", 0))
    const wins = yield* Effect.forEach(
      Array.from({ length: 20 }, (_, index) => index),
      (index) => records.replace({ table: "things", key: "race" }, 0, index),
      { concurrency: "unbounded" },
    )

    assert.strictEqual(wins.filter((won) => won).length, 1)
  }),

  "are removed with their tags": Effect.gen(function* () {
    const records = yield* Records
    const address = { table: "things", key: "d" }
    yield* records.insert(record("d", 1, ["removed"]))
    const removed = yield* records.remove(address)
    const again = yield* records.remove(address)
    const tagged = yield* records.tagged("things", "removed")

    yield* records.insert({ ...record("d", 1, ["removed"]), table: "others" })
    const others = yield* records.tagged("things", "removed")

    assert.deepStrictEqual([removed, again], [true, false])
    assert.deepStrictEqual(tagged, [])
    assert.deepStrictEqual(others, [])
  }),

  "are purged when they run out, and kept when they never do": Effect.gen(function* () {
    const records = yield* Records
    yield* records.purge(at(5))
    const { expiresAt: _, ...forever } = record("forever", 1, ["p"])
    yield* records.insert({ ...record("soon", 1, ["p"]), expiresAt: at(6) })
    yield* records.insert({ ...record("later", 1, ["p"]), expiresAt: at(8) })
    yield* records.insert(forever)
    const purged = yield* records.purge(at(7))
    const left = yield* records.tagged("things", "p")

    assert.strictEqual(purged, 1)
    assert.sameMembers(
      left.map(({ key }) => key),
      ["later", "forever"],
    )
  }),
}

export const contract = (declare: Declare): void =>
  Object.entries(cases).forEach(([name, test]) => declare(name, () => test))
