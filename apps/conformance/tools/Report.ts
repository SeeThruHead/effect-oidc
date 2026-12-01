import { Effect, FileSystem, Schema } from "effect"

export const ModuleResult = Schema.Struct({
  module: Schema.String,
  result: Schema.String,
  findings: Schema.Array(Schema.Struct({ condition: Schema.String, message: Schema.String })),
})
export type ModuleResult = typeof ModuleResult.Type

export const Report = Schema.Struct({
  plan: Schema.String,
  suite: Schema.String,
  commit: Schema.String,
  date: Schema.DateTimeUtcFromString,
  run: Schema.optionalKey(Schema.String),
  modules: Schema.Array(ModuleResult),
})
export type Report = typeof Report.Type

const Written = Schema.fromJsonString(Report, { space: 2 })

export const RESULTS = "../../conformance-results"

export const encode = Schema.encodeEffect(Written)

export const read = Effect.fnUntraced(function* (plan: string) {
  const files = yield* FileSystem.FileSystem
  const text = yield* files.readFileString(`${RESULTS}/${plan}.json`)

  return yield* Schema.decodeEffect(Written)(text)
})
