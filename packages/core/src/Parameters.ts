import { Array, Effect, Record, Schema } from "effect"
import { InvalidRequest } from "./OAuthError.ts"

export const Parameters = Schema.Record(Schema.String, Schema.String).pipe(
  Schema.brand("Parameters"),
)
export type Parameters = typeof Parameters.Type

export type Pair = readonly [name: string, value: string]

const REPEATABLE: ReadonlyArray<string> = ["resource", "audience"]

type Values = readonly [string, ...Array<string>]

const valuesOf = (pairs: ReadonlyArray<Pair>): Readonly<Record<string, Values>> =>
  Record.map(
    Array.groupBy(pairs, ([name]) => name),
    Array.map(([, value]) => value),
  )

const repeated = (values: Readonly<Record<string, Values>>): ReadonlyArray<string> =>
  Record.keys(Record.filter(values, (each, name) => each.length > 1 && !isRepeatable(name)))

export const isRepeatable = (name: string): boolean => REPEATABLE.includes(name)

export const joined = (values: ReadonlyArray<string>): string =>
  values.filter((value) => value !== "").join(" ")

export const fromPairs = Effect.fnUntraced(function* (pairs: ReadonlyArray<Pair>) {
  const values = valuesOf(pairs)
  const names = repeated(values)
  if (names.length > 0)
    return yield* new InvalidRequest({ description: `repeated parameter: ${names.join(", ")}` })

  return Parameters.make(Record.filter(Record.map(values, joined), (value) => value !== ""))
})

export const decode = <S extends Schema.ConstraintDecoder<unknown>>(schema: S) => {
  const decodeParameters = Schema.decodeUnknownEffect(schema)

  return (parameters: Parameters) =>
    decodeParameters(parameters).pipe(
      Effect.mapError((error) => new InvalidRequest({ description: descriptionOf(error.message) })),
    )
}

const descriptionOf = (message: string): string =>
  message.replaceAll(/[^\x20-\x21\x23-\x5b\x5d-\x7e]+/g, " ").slice(0, 300)
