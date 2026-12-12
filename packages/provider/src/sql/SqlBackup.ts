import { RecordsError } from "../storage/Records.ts"
import { Array, Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"

const FORMAT = "effect-oidc-backup"

export const BackedUp = Schema.Struct({
  table: Schema.String,
  key: Schema.String,
  value: Schema.Json,
  tags: Schema.Array(Schema.String),
  expiresAt: Schema.NullOr(Schema.Int),
})
export type BackedUp = typeof BackedUp.Type

const Header = Schema.Struct({
  format: Schema.Literal(FORMAT),
  version: Schema.Literal(1),
  records: Schema.Int,
})

export class BackupRefused extends Schema.TaggedError<
  BackupRefused,
  { readonly brand: unique symbol }
>()("BackupRefused", { reason: Schema.String }) {
  override get message() {
    return this.reason
  }
}

const encodeHeader = Schema.encodeEffect(Schema.fromJsonString(Header))

const encodeLine = Schema.encodeEffect(Schema.fromJsonString(BackedUp))

const decodeHeader = Schema.decodeEffect(Schema.fromJsonString(Header))

const decodeLine = Schema.decodeEffect(Schema.fromJsonString(BackedUp))

const refusing = (reason: string) => Effect.mapError(() => new BackupRefused({ reason }))

export const toText = Effect.fn("SqlBackup.toText")(function* (records: ReadonlyArray<BackedUp>) {
  const header = yield* encodeHeader({ format: FORMAT, version: 1, records: records.length })
  const lines = yield* Effect.forEach(records, (record) => encodeLine(record))

  return `${[header, ...lines].join("\n")}\n`
}, Effect.orDie)

export const fromText = Effect.fn("SqlBackup.fromText")(function* (text: string) {
  const lines = text.trimEnd().split("\n")
  const first = lines.slice(0, 1).join("")
  const header = yield* refusing("this is not a backup")(decodeHeader(first))
  const records = yield* refusing("the backup is damaged")(
    Effect.forEach(lines.slice(1), (line) => decodeLine(line)),
  )
  if (records.length !== header.records)
    return yield* new BackupRefused({ reason: "the backup is not all there" })

  return records
})

const Row = Schema.Struct({
  collection: Schema.String,
  key: Schema.String,
  value: Schema.fromJsonString(Schema.Json),
  expires_at: Schema.NullOr(Schema.Union([Schema.Int, Schema.FiniteFromString])),
  tag: Schema.NullOr(Schema.String),
})
type Row = typeof Row.Type

const decodeRows = Schema.decodeUnknownEffect(Schema.Array(Row))

const isSameRecord = (one: Row, other: Row): boolean =>
  one.key === other.key && one.collection === other.collection

const recordIn = (rows: Array.NonEmptyReadonlyArray<Row>): BackedUp => {
  const [{ collection, expires_at, key, value }] = rows

  return {
    table: collection,
    key,
    value,
    expiresAt: expires_at,
    tags: rows.flatMap(({ tag }) => (tag === null ? [] : [tag])),
  }
}

const failing =
  (operation: string) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Effect.mapError(effect, (cause) => new RecordsError({ operation, cause }))

const isRefusal = Schema.is(BackupRefused)

const decodeTables = Schema.decodeUnknownEffect(
  Schema.Array(Schema.Struct({ collection: Schema.String })),
)

export const tables = Effect.fn("SqlBackup.tables")(function* () {
  const sql = (yield* SqlClient.SqlClient).withoutTransforms()
  const rows = yield* sql`SELECT DISTINCT collection FROM oidc_records ORDER BY collection`
  const decoded = yield* decodeTables(rows)

  return decoded.map(({ collection }) => collection)
}, failing("tables"))

export const dump = Effect.fn("SqlBackup.dump")(function* (kept: ReadonlyArray<string>) {
  const sql = (yield* SqlClient.SqlClient).withoutTransforms()
  const rows = yield* sql`SELECT r.collection, r.key, r.value, r.expires_at, t.tag
    FROM oidc_records r
    LEFT JOIN oidc_record_tags t ON t.collection = r.collection AND t.key = r.key
    WHERE ${sql.in("r.collection", kept)}
    ORDER BY r.collection, r.key, t.tag`
  const decoded = yield* decodeRows(rows)

  return Array.match(decoded, {
    onEmpty: () => [],
    onNonEmpty: (found) => Array.groupWith(found, isSameRecord).map(recordIn),
  })
}, failing("dump"))

const insert = Effect.fnUntraced(function* (sql: SqlClient.SqlClient, record: BackedUp) {
  const value = yield* Schema.encodeEffect(Schema.fromJsonString(Schema.Json))(record.value)
  yield* sql`INSERT INTO oidc_records (collection, key, value, version, expires_at)
    VALUES (${record.table}, ${record.key}, ${value}, 0, ${record.expiresAt})`
  yield* Effect.forEach(
    record.tags,
    (tag) =>
      sql`INSERT INTO oidc_record_tags (collection, tag, key)
        VALUES (${record.table}, ${tag}, ${record.key})`,
    { discard: true },
  )
})

const loadInto = Effect.fnUntraced(function* (
  sql: SqlClient.SqlClient,
  records: ReadonlyArray<BackedUp>,
) {
  const present = yield* sql`SELECT key FROM oidc_records LIMIT 1`
  if (present.length > 0)
    return yield* new BackupRefused({ reason: "the database is not empty; restore into a new one" })

  yield* Effect.forEach(records, (record) => insert(sql, record), { discard: true })
})

export const load = Effect.fn("SqlBackup.load")(function* (records: ReadonlyArray<BackedUp>) {
  const sql = (yield* SqlClient.SqlClient).withoutTransforms()

  yield* loadInto(sql, records).pipe(
    sql.withTransaction,
    Effect.mapError((error) =>
      isRefusal(error) ? error : new RecordsError({ operation: "load", cause: error }),
    ),
  )
})
