import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { PgClient } from "@effect/sql-pg"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { Effect, Layer, Redacted } from "effect"
import { Settings, SettingsInvalid } from "./Settings.ts"

const SQLITE = "sqlite:"

const isPostgres = (url: string): boolean => /^postgres(ql)?:/.test(url)

const sqlLayer = (url: string) =>
  url.startsWith(SQLITE)
    ? SqlRecords.layer.pipe(
        Layer.provide(SqliteClient.layer({ filename: url.slice(SQLITE.length) })),
      )
    : SqlRecords.layer.pipe(Layer.provide(PgClient.layer({ url: Redacted.make(url) })))

const isSupported = (url: string): boolean => url.startsWith(SQLITE) || isPostgres(url)

export const layer = Layer.unwrap(
  Effect.gen(function* () {
    const { database } = yield* Settings
    if (!isSupported(database))
      return yield* new SettingsInvalid({
        path: "database",
        cause: `${database.split(":")[0]} is not sqlite or postgres`,
      })

    return sqlLayer(database)
  }),
)
