import { Context, DateTime, Effect, Layer, Option, Record, Schema } from "effect"
import type { AccountId, SessionId } from "../identifier/Ids.ts"
import * as Table from "../storage/Table.ts"

export class EndingsUnavailable extends Schema.TaggedError<
  EndingsUnavailable,
  { readonly brand: unique symbol }
>()("EndingsUnavailable", { cause: Schema.Defect() }) {}

export const Ending = Schema.Struct({
  times: Schema.Int,
  sessions: Schema.Record(Schema.String, Schema.DateTimeUtc),
})
export type Ending = typeof Ending.Type

const never: Ending = { times: 0, sessions: {} }

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new EndingsUnavailable({ cause }))

export class Endings extends Context.Service<
  Endings,
  {
    readonly of: (account: AccountId) => Effect.Effect<Ending, EndingsUnavailable>
    readonly endAccount: (account: AccountId) => Effect.Effect<Ending, EndingsUnavailable>
    readonly endSession: (ended: {
      readonly account: AccountId
      readonly session: SessionId
      readonly until: DateTime.Utc
    }) => Effect.Effect<void, EndingsUnavailable>
  }
>()("@effect-oidc/provider/account/Endings") {
  static readonly layer = Layer.effect(
    Endings,
    Effect.gen(function* () {
      const table = yield* Table.make("endings", Ending)

      const of = Effect.fn("Endings.of")(function* (account: AccountId) {
        const found = yield* table.find(account)

        return Option.getOrElse(found, () => never)
      }, unavailable)

      const change = Effect.fnUntraced(function* (
        account: AccountId,
        next: (current: Ending) => Ending,
      ) {
        yield* table.insert(account, never, {})
        const changed = yield* table.change(account, (current) => {
          const value = next(current)

          return { value, result: value }
        })

        return yield* Effect.fromOption(changed)
      }, unavailable)

      const endAccount = Effect.fn("Endings.endAccount")((account: AccountId) =>
        change(account, ({ times }) => ({ times: times + 1, sessions: {} })),
      )

      const endSession = Effect.fn("Endings.endSession")(function* (ended: {
        readonly account: AccountId
        readonly session: SessionId
        readonly until: DateTime.Utc
      }) {
        const now = yield* DateTime.now
        yield* change(ended.account, ({ sessions, times }) => ({
          times,
          sessions: {
            ...Record.filter(sessions, (until) => DateTime.isLessThan(now, until)),
            [ended.session]: ended.until,
          },
        }))
      })

      return Endings.of({ of, endAccount, endSession })
    }),
  )
}
