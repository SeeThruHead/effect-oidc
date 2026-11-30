import { Array, Effect, Record, Schema } from "effect"
import { InvalidRequest } from "./OAuthError.ts"

export const Parameters = Schema.Record(Schema.String, Schema.String).pipe(
  Schema.brand("Parameters"),
)
export type Parameters = typeof Parameters.Type

export type Pair = readonly [name: string, value: string]

const hasValue = ([, value]: Pair): boolean => value !== ""

const repeated = (pairs: ReadonlyArray<Pair>): ReadonlyArray<string> =>
  Record.keys(
    Record.filter(
      Array.groupBy(pairs, ([name]) => name),
      (group) => group.length > 1,
    ),
  )

export const fromPairs = Effect.fnUntraced(function* (pairs: ReadonlyArray<Pair>) {
  const names = repeated(pairs)
  if (names.length > 0)
    return yield* new InvalidRequest({ description: `repeated parameter: ${names.join(", ")}` })

  return Parameters.make(Record.fromEntries(pairs.filter(hasValue)))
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
