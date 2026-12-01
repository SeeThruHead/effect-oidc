import { Records } from "@effect-oidc/provider/storage/Records"
import { RotatingKeys } from "@effect-oidc/provider/rotating-keys/RotatingKeys"
import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { Config, Duration, Effect, Layer, Redacted } from "effect"

const Stored = Layer.unwrap(
  Effect.map(Config.String("DATABASE_FILE"), (filename) =>
    SqlRecords.layer.pipe(Layer.provide(SqliteClient.layer({ filename }))),
  ),
)

const Keys = Layer.unwrap(
  Effect.map(Config.Redacted("WRAPPING_KEY"), (key) =>
    RotatingKeys.layer({
      algorithms: ["ES256"],
      wrappingKey: Redacted.make({ kty: "oct", k: Redacted.value(key) }),
      announceFor: Duration.days(1),
      rotateEvery: Duration.days(90),
      keepFor: Duration.days(1),
    }),
  ),
)

export const layer = Layer.mergeAll(Keys, Records.layerPurge(Duration.hours(1))).pipe(
  Layer.provideMerge(Stored),
)
