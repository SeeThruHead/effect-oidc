import { Records, RecordsError, type Address, type NewRecord } from "../storage/Records.ts"
import { DateTime, Effect, Layer, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"

const Row = Schema.Struct({
  key: Schema.String,
  value: Schema.fromJsonString(Schema.Json),
  version: Schema.Int,
})

const decodeRows = Schema.decodeUnknownEffect(Schema.Array(Row))

const encodeValue = Schema.encodeEffect(Schema.fromJsonString(Schema.Json))

const failing =
  (operation: string) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Effect.mapError(effect, (cause) => new RecordsError({ operation, cause }))

const millis = (expiresAt: DateTime.Utc | undefined): number | null =>
  expiresAt === undefined ? null : DateTime.toEpochMillis(expiresAt)

const tables = Effect.fnUntraced(function* (sql: SqlClient.SqlClient) {
  yield* sql`CREATE TABLE IF NOT EXISTS oidc_records (
    collection VARCHAR(64) NOT NULL,
    key VARCHAR(320) NOT NULL,
    value TEXT NOT NULL,
    version INTEGER NOT NULL,
    expires_at BIGINT,
    PRIMARY KEY (collection, key)
  )`
  yield* sql`CREATE INDEX IF NOT EXISTS oidc_records_expiry ON oidc_records (expires_at)`
  yield* sql`CREATE TABLE IF NOT EXISTS oidc_record_tags (
    collection VARCHAR(64) NOT NULL,
    tag VARCHAR(320) NOT NULL,
    key VARCHAR(320) NOT NULL,
    PRIMARY KEY (collection, tag, key)
  )`
  yield* sql`CREATE INDEX IF NOT EXISTS oidc_record_tags_key ON oidc_record_tags (collection, key)`
})

export const layer = Layer.effect(
  Records,
  Effect.gen(function* () {
    const sql = (yield* SqlClient.SqlClient).withoutTransforms()

    yield* tables(sql)

    const tagRows = Effect.fnUntraced(function* ({ key, table, tags }: NewRecord) {
      yield* Effect.forEach(
        tags,
        (tag) =>
          sql`INSERT INTO oidc_record_tags (collection, tag, key)
            VALUES (${table}, ${tag}, ${key}) ON CONFLICT DO NOTHING`,
        { discard: true },
      )
    })

    const insert = Effect.fn("SqlRecords.insert")(
      function* (record: NewRecord) {
        const value = yield* encodeValue(record.value)
        const written = yield* sql`INSERT INTO oidc_records
          (collection, key, value, version, expires_at)
          VALUES (${record.table}, ${record.key}, ${value}, 0, ${millis(record.expiresAt)})
          ON CONFLICT DO NOTHING RETURNING key`
        if (written.length === 0) return false
        yield* tagRows(record)

        return true
      },
      sql.withTransaction,
      failing("insert"),
    )

    const put = Effect.fn("SqlRecords.put")(
      function* (record: NewRecord) {
        const value = yield* encodeValue(record.value)
        yield* sql`INSERT INTO oidc_records
          (collection, key, value, version, expires_at)
          VALUES (${record.table}, ${record.key}, ${value}, 0, ${millis(record.expiresAt)})
          ON CONFLICT (collection, key) DO UPDATE SET
            value = excluded.value,
            expires_at = excluded.expires_at,
            version = oidc_records.version + 1`
        yield* sql`DELETE FROM oidc_record_tags
          WHERE collection = ${record.table} AND key = ${record.key}`
        yield* tagRows(record)
      },
      sql.withTransaction,
      failing("put"),
    )

    const find = Effect.fn("SqlRecords.find")(function* ({ key, table }: Address) {
      const rows = yield* sql`SELECT key, value, version FROM oidc_records
        WHERE collection = ${table} AND key = ${key}`
      const found = yield* decodeRows(rows)

      return Option.fromUndefinedOr(found[0])
    }, failing("find"))

    const tagged = Effect.fn("SqlRecords.tagged")(function* (table: string, tag: string) {
      const rows = yield* sql`SELECT r.key, r.value, r.version FROM oidc_records r
        JOIN oidc_record_tags t ON t.collection = r.collection AND t.key = r.key
        WHERE t.collection = ${table} AND t.tag = ${tag}`

      return yield* decodeRows(rows)
    }, failing("tagged"))

    const replace = Effect.fn("SqlRecords.replace")(function* (
      { key, table }: Address,
      expected: number,
      changed: Schema.Json,
    ) {
      const value = yield* encodeValue(changed)
      const written = yield* sql`UPDATE oidc_records
        SET value = ${value}, version = version + 1
        WHERE collection = ${table} AND key = ${key} AND version = ${expected}
        RETURNING key`

      return written.length > 0
    }, failing("replace"))

    const remove = Effect.fn("SqlRecords.remove")(
      function* ({ key, table }: Address) {
        yield* sql`DELETE FROM oidc_record_tags WHERE collection = ${table} AND key = ${key}`
        const removed = yield* sql`DELETE FROM oidc_records
          WHERE collection = ${table} AND key = ${key} RETURNING key`

        return removed.length > 0
      },
      sql.withTransaction,
      failing("remove"),
    )

    const purge = Effect.fn("SqlRecords.purge")(
      function* (now: DateTime.Utc) {
        const before = millis(now)
        yield* sql`DELETE FROM oidc_record_tags WHERE EXISTS (
          SELECT 1 FROM oidc_records r
          WHERE r.collection = oidc_record_tags.collection
            AND r.key = oidc_record_tags.key
            AND r.expires_at <= ${before})`
        const removed = yield* sql`DELETE FROM oidc_records
          WHERE expires_at <= ${before} RETURNING key`

        return removed.length
      },
      sql.withTransaction,
      failing("purge"),
    )

    return Records.of({ insert, put, find, tagged, replace, remove, purge })
  }),
)
