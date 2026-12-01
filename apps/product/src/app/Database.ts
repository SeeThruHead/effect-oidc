import type { Records } from "@effect-oidc/provider/storage/Records"
import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { PgClient } from "@effect/sql-pg"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { Effect, Layer, Redacted } from "effect"
import type { SqlClient, SqlError } from "effect/sql"
import { Settings } from "./Settings.ts"
import { SettingsInvalid } from "./SettingsInvalid.ts"

const SQLITE = "sqlite:"

const isPostgres = (url: string): boolean => /^postgres(ql)?:/.test(url)

type Opened = Layer.Layer<Records | SqlClient.SqlClient, SqlError.SqlError>

const sqlLayer = (url: string): Opened =>
  url.startsWith(SQLITE)
    ? SqlRecords.layer.pipe(
        Layer.provideMerge(SqliteClient.layer({ filename: url.slice(SQLITE.length) })),
      )
    : SqlRecords.layer.pipe(Layer.provideMerge(PgClient.layer({ url: Redacted.make(url) })))

const isSupported = (url: string): boolean => url.startsWith(SQLITE) || isPostgres(url)

export const layer = Layer.unwrap(
  Effect.gen(function* () {
    const { database } = yield* Settings
    if (!isSupported(database))
      return yield* new SettingsInvalid({
        setting: "database",
        cause: `${database.split(":")[0]} is not sqlite or postgres`,
      })

    return sqlLayer(database)
  }),
)
