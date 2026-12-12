import { PgliteClient } from "@effect/sql-pglite"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { SqlClient } from "effect/sql"
import { Records } from "../storage/Records.ts"
import { contract } from "../storage/testing/Contract.ts"
import * as SqlRecords from "./SqlRecords.ts"

const Sqlite = SqlRecords.layer.pipe(
  Layer.provideMerge(SqliteClient.layer({ filename: ":memory:" })),
  Layer.orDie,
)

const Pglite = SqlRecords.layer.pipe(Layer.provideMerge(PgliteClient.layer({})), Layer.orDie)

describe("records in SQLite", () => {
  layer(Sqlite)((it) => contract(it.effect))
})

describe("records in PostgreSQL", () => {
  layer(Pglite)((it) => contract(it.effect))
})

layer(Sqlite)("a database that fails", (it) => {
  it.effect("is a records error that names the operation", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const sql = yield* SqlClient.SqlClient
      yield* sql`DROP TABLE oidc_records`
      const error = yield* Effect.flip(records.find({ table: "things", key: "a" }))

      assert.strictEqual(error._tag, "RecordsError")
      assert.include(error, { operation: "find" })
    }),
  )
})
