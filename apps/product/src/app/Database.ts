import * as SqlRecords from "@effect-oidc/store-sql/SqlRecords"
import { PgClient } from "@effect/sql-pg"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { Effect, Layer, Redacted } from "effect"
import { Settings } from "./Settings.ts"
import { SettingsInvalid } from "./SettingsInvalid.ts"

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
        setting: "database",
        cause: `${database.split(":")[0]} is not sqlite or postgres`,
      })

    return sqlLayer(database)
  }),
)
