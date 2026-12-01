import {
  Context,
  DateTime,
  Effect,
  HashMap,
  Layer,
  Option,
  Ref,
  Schedule,
  Schema,
  type Duration,
} from "effect"

export class RecordsError extends Schema.TaggedError<
  RecordsError,
  { readonly brand: unique symbol }
>()("RecordsError", { operation: Schema.String, cause: Schema.Defect() }) {}

export type Address = { readonly table: string; readonly key: string }

export type Stored = {
  readonly key: string
  readonly value: Schema.Json
  readonly version: number
}

export type NewRecord = Address & {
  readonly value: Schema.Json
  readonly tags: ReadonlyArray<string>
  readonly expiresAt?: DateTime.Utc
}

type Row = NewRecord & { readonly version: number }

const addressOf = ({ table, key }: Address): string => `${table}/${key}`

const hasExpired = ({ expiresAt }: Row, now: DateTime.Utc): boolean =>
  expiresAt !== undefined && !DateTime.isGreaterThan(expiresAt, now)

const stored = (row: Row): Stored => ({ key: row.key, value: row.value, version: row.version })

const reportPurge = (removed: number) => Effect.annotateCurrentSpan({ "records.removed": removed })

export class Records extends Context.Service<
  Records,
  {
    readonly insert: (record: NewRecord) => Effect.Effect<boolean, RecordsError>
    readonly put: (record: NewRecord) => Effect.Effect<void, RecordsError>
    readonly find: (address: Address) => Effect.Effect<Option.Option<Stored>, RecordsError>
    readonly tagged: (
      table: string,
      tag: string,
    ) => Effect.Effect<ReadonlyArray<Stored>, RecordsError>
    readonly replace: (
      address: Address,
      expected: number,
      value: Schema.Json,
    ) => Effect.Effect<boolean, RecordsError>
    readonly remove: (address: Address) => Effect.Effect<boolean, RecordsError>
    readonly purge: (now: DateTime.Utc) => Effect.Effect<number, RecordsError>
  }
>()("@effect-oidc/provider/storage/Records") {
  static readonly layerMemory = Layer.effect(
    Records,
    Effect.gen(function* () {
      const rows = yield* Ref.make(HashMap.empty<string, Row>())

      const insert = (record: NewRecord) =>
        Ref.modify(rows, (all) =>
          HashMap.has(all, addressOf(record))
            ? [false, all]
            : [true, HashMap.set(all, addressOf(record), { ...record, version: 0 })],
        )

      const put = (record: NewRecord) =>
        Ref.update(rows, (all) => {
          const version = Option.match(HashMap.get(all, addressOf(record)), {
            onNone: () => 0,
            onSome: (row) => row.version + 1,
          })

          return HashMap.set(all, addressOf(record), { ...record, version })
        })

      const find = (address: Address) =>
        Effect.map(Ref.get(rows), (all) => Option.map(HashMap.get(all, addressOf(address)), stored))

      const tagged = (table: string, tag: string) =>
        Effect.map(Ref.get(rows), (all) =>
          HashMap.toValues(all)
            .filter((row) => row.table === table && row.tags.includes(tag))
            .map(stored),
        )

      const replace = (address: Address, expected: number, value: Schema.Json) =>
        Ref.modify(rows, (all) => {
          const current = Option.filter(
            HashMap.get(all, addressOf(address)),
            (row) => row.version === expected,
          )
          if (Option.isNone(current)) return [false, all]

          return [
            true,
            HashMap.set(all, addressOf(address), {
              ...current.value,
              value,
              version: expected + 1,
            }),
          ]
        })

      const remove = (address: Address) =>
        Ref.modify(rows, (all) => [
          HashMap.has(all, addressOf(address)),
          HashMap.remove(all, addressOf(address)),
        ])

      const purge = (now: DateTime.Utc) =>
        Ref.modify(rows, (all) => {
          const kept = HashMap.filter(all, (row) => !hasExpired(row, now))

          return [HashMap.size(all) - HashMap.size(kept), kept]
        })

      return Records.of({ insert, put, find, tagged, replace, remove, purge })
    }),
  )

  static readonly layerPurge = (every: Duration.Duration) =>
    Layer.effectDiscard(
      Effect.gen(function* () {
        const records = yield* Records
        const round = DateTime.now.pipe(
          Effect.flatMap(records.purge),
          Effect.tap(reportPurge),
          Effect.withSpan("Records.purge"),
          Effect.catch((error) => Effect.logError(error)),
        )

        yield* round.pipe(Effect.repeat(Schedule.spaced(every)), Effect.forkScoped)
      }),
    )
}
