import { Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import { groupOf } from "../http/ClientAddress.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"

const WINDOW = Duration.minutes(5)

const PER_ADDRESS = 60

const PER_PAIR = 10

const PER_ACCOUNT = 200

export class TriesUnavailable extends Schema.TaggedError<
  TriesUnavailable,
  { readonly brand: unique symbol }
>()("TriesUnavailable", { cause: Schema.Defect() }) {}

export type Limit = {
  readonly name: string
  readonly most: number
  readonly within?: Duration.Duration
}

export type Try = { readonly address: Option.Option<string>; readonly account: string }

const Counted = Schema.Struct({ count: Schema.Int })

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new TriesUnavailable({ cause }))

const limitsFrom = (address: string, account: string): ReadonlyArray<Limit> => {
  const group = groupOf(address)

  return [
    { name: `address ${group}`, most: PER_ADDRESS },
    { name: `pair ${group} ${account}`, most: PER_PAIR },
    { name: `account ${account}`, most: PER_ACCOUNT },
  ]
}

export const limitsFor = ({ account, address }: Try): ReadonlyArray<Limit> =>
  Option.match(address, {
    onNone: () => [{ name: `unplaced ${account}`, most: PER_PAIR }],
    onSome: (known) => limitsFrom(known, account),
  })

export class Tries extends Context.Service<
  Tries,
  {
    readonly allows: (limits: ReadonlyArray<Limit>) => Effect.Effect<boolean, TriesUnavailable>
  }
>()("@effect-oidc/provider/tries/Tries") {
  static readonly layer = Layer.effect(
    Tries,
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const table = yield* Table.make("tries", Counted)

      const counted = Effect.fnUntraced(function* (name: string, within: Duration.Duration) {
        const now = yield* DateTime.now
        const window = Math.floor(DateTime.toEpochMillis(now) / Duration.toMillis(within))
        const key = yield* secrets.hash(`${window} ${name}`)
        const expiresAt = DateTime.addDuration(now, within)
        yield* table.insert(key, { count: 0 }, { expiresAt })
        const changed = yield* table.change(key, ({ count }) => ({
          value: { count: count + 1 },
          result: count + 1,
        }))

        return yield* Effect.fromOption(changed)
      })

      const isWithin = ({ most, name, within = WINDOW }: Limit) =>
        Effect.map(counted(name, within), (count) => count <= most)

      const allows = Effect.fn("Tries.allows")(function* (limits: ReadonlyArray<Limit>) {
        const within = yield* Effect.forEach(limits, isWithin)

        return within.every((isIn) => isIn)
      }, unavailable)

      return Tries.of({ allows })
    }),
  )
}
