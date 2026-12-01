import { Records } from "@effect-oidc/provider/storage/Records"
import * as SqlBackup from "@effect-oidc/provider/sql/SqlBackup"
import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { PgliteClient } from "@effect/sql-pglite"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"

const makeSqlite = () =>
  SqlRecords.layer.pipe(
    Layer.provideMerge(SqliteClient.layer({ filename: ":memory:" })),
    Layer.orDie,
  )

const Pglite = SqlRecords.layer.pipe(Layer.provideMerge(PgliteClient.layer({})), Layer.orDie)

const later = DateTime.makeUnsafe(4_000_000_000_000)

const fill = Effect.gen(function* () {
  const records = yield* Records
  yield* records.put({ table: "users", key: "a", value: { n: "é\n" }, tags: ["all", "x"] })
  yield* records.put({ table: "users", key: "b", value: [1, null], tags: [], expiresAt: later })
  yield* records.put({ table: "groups", key: "a", value: "same key", tags: ["all"] })
  yield* records.put({ table: "sessions", key: "s", value: {}, tags: [] })
})

const tables = ["users", "groups"]

const readBack = Effect.gen(function* () {
  const records = yield* Records

  return yield* Effect.all({
    tagged: records.tagged("users", "x"),
    group: records.find({ table: "groups", key: "a" }),
    session: records.find({ table: "sessions", key: "s" }),
  })
})

type Store = Layer.Layer<Records | SqlClient.SqlClient>

class Target extends Context.Service<Target, Context.Context<Records | SqlClient.SqlClient>>()(
  "@effect-oidc/end-to-end/Target",
) {}

const started = (store: Store, target: Store) =>
  Layer.effect(Target, Layer.build(Layer.fresh(target))).pipe(Layer.provideMerge(store))

const contract = (name: string, store: Store, target: Store) =>
  layer(started(store, target), { timeout: "30 seconds" })(`a backup of ${name}`, (test) => {
    test.effect("restores into another database what it was asked to keep", () =>
      Effect.gen(function* () {
        yield* fill
        const dumped = yield* SqlBackup.dump(tables)
        const present = yield* SqlBackup.tables()
        const text = yield* SqlBackup.toText(dumped)
        const read = yield* SqlBackup.fromText(text)
        const into = yield* Target
        const restored = yield* Effect.gen(function* () {
          yield* SqlBackup.load(read)
          const again = yield* SqlBackup.dump(tables)
          const found = yield* readBack

          return { again, found }
        }).pipe(Effect.provideContext(into))

        assert.deepStrictEqual(present, ["groups", "sessions", "users"])
        assert.strictEqual(dumped.length, 3)
        assert.deepStrictEqual(read, dumped)
        assert.deepStrictEqual(restored.again, dumped)
        assert.deepStrictEqual(
          restored.found.tagged.map(({ key, value }) => [key, value]),
          [["a", { n: "é\n" }]],
        )
        assert.isTrue(Option.isSome(restored.found.group))
        assert.isTrue(Option.isNone(restored.found.session))
      }),
    )

    test.effect("is refused by a database that holds anything", () =>
      Effect.gen(function* () {
        yield* fill
        const dumped = yield* SqlBackup.dump(tables)
        const refused = yield* Effect.flip(SqlBackup.load(dumped))

        assert.strictEqual(refused._tag, "BackupRefused")
        assert.include(refused.message, "not empty")
      }),
    )
  })

contract("SQLite", makeSqlite(), Pglite)
contract("Postgres", Pglite, makeSqlite())

layer(SqliteClient.layer({ filename: ":memory:" }))("a database without records", (test) => {
  test.effect("has nothing to back up, and says so", () =>
    Effect.gen(function* () {
      const failed = yield* Effect.flip(SqlBackup.dump(tables))

      assert.strictEqual(failed._tag, "RecordsError")
    }),
  )
})

layer(makeSqlite())("a broken backup", (test) => {
  test.effect("is restored not at all", () =>
    Effect.gen(function* () {
      const twice = { table: "users", key: "a", value: 1, tags: [], expiresAt: null }
      const failed = yield* Effect.flip(SqlBackup.load([twice, twice]))
      const left = yield* SqlBackup.dump(tables)

      assert.strictEqual(failed._tag, "RecordsError")
      assert.deepStrictEqual(left, [])
    }),
  )

  test.effect("is not read", () =>
    Effect.gen(function* () {
      const one = { table: "users", key: "a", value: 1, tags: [], expiresAt: null }
      const text = yield* SqlBackup.toText([one, one])
      const cut = text.split("\n").slice(0, 2).join("\n")
      const reasons = yield* Effect.forEach(["", "{}", `${text}{"half`, cut], (broken) =>
        Effect.map(Effect.flip(SqlBackup.fromText(broken)), ({ reason }) => reason),
      )

      assert.deepStrictEqual(reasons, [
        "this is not a backup",
        "this is not a backup",
        "the backup is damaged",
        "the backup is not all there",
      ])
    }),
  )
})

describe("a backup's text", () => {
  it.effect.prop(
    "reads back as what was written",
    [
      Schema.Array(
        Schema.Struct({
          ...SqlBackup.BackedUp.fields,
          value: Schema.NullOr(Schema.String),
          expiresAt: Schema.NullOr(
            Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 9e12 })),
          ),
        }),
      ),
    ],
    Effect.fnUntraced(function* ([records]) {
      const text = yield* SqlBackup.toText(records)

      const read = yield* SqlBackup.fromText(text)

      assert.deepStrictEqual(read, [...records])
    }),
  )
})
