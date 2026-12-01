import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { Records } from "@effect-oidc/provider/storage/Records"
import { PgClient } from "@effect/sql-pg"
import { PgliteClient } from "@effect/sql-pglite"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { BunCrypto } from "@effect/platform-bun"
import { Effect, Layer, Redacted } from "effect"
import { SecureRandom } from "effect/crypto"
import { Hex } from "effect/encoding"
import { SqlClient } from "effect/sql"

export const server = Bun.env["POSTGRES_URL"]

const urlIn = (url: string, schema: string) => {
  const within = new URL(url)
  within.searchParams.set("options", `-c search_path=${schema}`)

  return Redacted.make(within.href)
}

const schemaOn = Effect.fnUntraced(function* (url: string) {
  const random = yield* SecureRandom.SecureRandom
  const bytes = yield* random.randomBytes(12)
  const name = `t${Hex.encode(bytes)}`
  const run = (statement: string) =>
    Effect.flatMap(SqlClient.SqlClient, (sql) => sql.unsafe(statement)).pipe(
      Effect.provide(PgClient.layer({ url: Redacted.make(url) })),
      Effect.orDie,
    )
  yield* Effect.acquireRelease(run(`CREATE SCHEMA ${name}`), () =>
    run(`DROP SCHEMA ${name} CASCADE`),
  )

  return name
})

const serverClient = (url: string) =>
  Layer.unwrap(
    Effect.map(schemaOn(url), (schema) => PgClient.layer({ url: urlIn(url, schema) })),
  ).pipe(Layer.provide(BunCrypto.layer))

const over = <E>(client: Layer.Layer<SqlClient.SqlClient, E>): Layer.Layer<Records> =>
  SqlRecords.layer.pipe(Layer.provide(client), Layer.orDie)

export const stores: Readonly<Record<string, Layer.Layer<Records>>> = {
  memory: Records.layerMemory,
  SQLite: over(SqliteClient.layer({ filename: ":memory:" })),
  PostgreSQL: over(PgliteClient.layer({})),
  ...(server === undefined ? {} : { "a PostgreSQL server": over(serverClient(server)) }),
}
