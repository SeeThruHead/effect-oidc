import { Effect, FileSystem, Schema } from "effect"

const Listed = Schema.fromJsonString(
  Schema.Array(Schema.Struct({ name: Schema.String, features: Schema.String })),
)

export const listed = Effect.gen(function* () {
  const files = yield* FileSystem.FileSystem
  const text = yield* files.readFileString("suite/plans.json")

  return yield* Schema.decodeEffect(Listed)(text)
})
