import { Effect, Option, Schema, type DateTime } from "effect"
import { Secrets } from "./Secrets.ts"
import { Records, type RecordsError } from "./Records.ts"

const ATTEMPTS = 50

export class Contended extends Schema.TaggedError<Contended, { readonly brand: unique symbol }>()(
  "Contended",
  { table: Schema.String },
) {}

export type Change<A, B> = { readonly value: A; readonly result: B }

export type Retention = {
  readonly expiresAt?: DateTime.Utc
  readonly tags?: ReadonlyArray<string>
}

export type Table<A> = {
  readonly insert: (
    key: string,
    value: A,
    options: Retention,
  ) => Effect.Effect<boolean, RecordsError>
  readonly put: (key: string, value: A, options: Retention) => Effect.Effect<void, RecordsError>
  readonly find: (key: string) => Effect.Effect<Option.Option<A>, RecordsError>
  readonly tagged: (tag: string) => Effect.Effect<ReadonlyArray<A>, RecordsError>
  readonly change: <B>(
    key: string,
    decide: (current: A) => Change<A, B>,
  ) => Effect.Effect<Option.Option<B>, RecordsError | Contended>
  readonly remove: (key: string) => Effect.Effect<boolean, RecordsError>
}

export const make = Effect.fnUntraced(function* <A, Stored>(
  table: string,
  schema: Schema.ConstraintCodec<A, Stored>,
) {
  const records = yield* Records
  const codec = Schema.toCodecJson(schema)
  const encode = Schema.encodeEffect(codec)
  const decode = Schema.decodeUnknownEffect(codec)
  const read = (value: Schema.Json) => Effect.orDie(decode(value))

  const recordOf = Effect.fnUntraced(function* (key: string, value: A, retention: Retention) {
    const written = yield* Effect.orDie(encode(value))
    const { tags = [], ...expiry } = retention

    return { table, key, value: written, tags, ...expiry }
  })

  const change = Effect.fnUntraced(function* <B>(
    key: string,
    decide: (current: A) => Change<A, B>,
    attempt: number,
  ): Effect.fn.Return<Option.Option<B>, RecordsError | Contended> {
    if (attempt > ATTEMPTS) return yield* new Contended({ table })

    const found = yield* records.find({ table, key })
    if (Option.isNone(found)) return Option.none()

    const current = yield* read(found.value.value)
    const { value, result } = decide(current)
    const written = yield* Effect.orDie(encode(value))
    const won = yield* records.replace({ table, key }, found.value.version, written)

    return won ? Option.some(result) : yield* change(key, decide, attempt + 1)
  })

  const made: Table<A> = {
    insert: Effect.fnUntraced(function* (key, value, retention) {
      const record = yield* recordOf(key, value, retention)

      return yield* records.insert(record)
    }),
    put: Effect.fnUntraced(function* (key, value, retention) {
      const record = yield* recordOf(key, value, retention)

      yield* records.put(record)
    }),
    find: Effect.fnUntraced(function* (key) {
      const found = yield* records.find({ table, key })

      return yield* Effect.transposeOption(Option.map(found, ({ value }) => read(value)))
    }),
    tagged: Effect.fnUntraced(function* (tag) {
      const found = yield* records.tagged(table, tag)

      return yield* Effect.forEach(found, ({ value }) => read(value))
    }),
    change: (key, decide) => change(key, decide, 1),
    remove: (key) => records.remove({ table, key }),
  }

  return made
})

export const makeSecret = Effect.fnUntraced(function* <A, Stored>(
  name: string,
  schema: Schema.ConstraintCodec<A, Stored>,
) {
  const secrets = yield* Secrets
  const table = yield* make(name, schema)
  const hashed =
    <B, E>(use: (hash: string) => Effect.Effect<B, E>) =>
    (secret: string) =>
      Effect.flatMap(secrets.hash(secret), use)

  return {
    insert: (secret: string, value: A, options: { readonly expiresAt: DateTime.Utc }) =>
      hashed((hash) => table.insert(hash, value, options))(secret),
    find: hashed(table.find),
    remove: hashed(table.remove),
  }
})
