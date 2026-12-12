import { Array, Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { AccountId, ClientId, Scope } from "../identifier/Ids.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import * as Table from "../storage/Table.ts"

export class ConsentsUnavailable extends Schema.TaggedError<
  ConsentsUnavailable,
  { readonly brand: unique symbol }
>()("ConsentsUnavailable", { cause: Schema.Defect() }) {}

const Consent = Schema.Struct({
  account: AccountId,
  client: ClientId,
  scopes: Schema.Array(Scope),
  expiresAt: Schema.DateTimeUtc,
})

export type Pair = { readonly account: AccountId; readonly client: ClientId }

const keyOf = ({ account, client }: Pair): string => `${account} ${client}`

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new ConsentsUnavailable({ cause }))

export class Consents extends Context.Service<
  Consents,
  {
    readonly granted: (pair: Pair) => Effect.Effect<ReadonlyArray<Scope>, ConsentsUnavailable>
    readonly grant: (
      pair: Pair,
      scopes: ReadonlyArray<Scope>,
    ) => Effect.Effect<void, ConsentsUnavailable>
    readonly withdraw: (pair: Pair) => Effect.Effect<void, ConsentsUnavailable>
  }
>()("@effect-oidc/provider/interaction/Consents") {
  static readonly layer = Layer.effect(
    Consents,
    Effect.gen(function* () {
      const { lifetimes } = yield* ProviderConfig
      const table = yield* Table.make("consents", Consent)

      const granted = Effect.fn("Consents.granted")(function* (pair: Pair) {
        const now = yield* DateTime.now
        const found = yield* table.find(keyOf(pair))

        return Option.match(
          Option.filter(found, (consent) => DateTime.isLessThan(now, consent.expiresAt)),
          { onNone: () => [], onSome: (consent) => consent.scopes },
        )
      }, unavailable)

      const grant = Effect.fn("Consents.grant")(function* (
        pair: Pair,
        scopes: ReadonlyArray<Scope>,
      ) {
        const now = yield* DateTime.now
        const known = yield* granted(pair)
        const expiresAt = DateTime.addDuration(now, lifetimes.consent)

        yield* table.put(
          keyOf(pair),
          { ...pair, scopes: Array.union(known, scopes), expiresAt },
          { expiresAt, tags: [`account:${pair.account}`] },
        )
      }, unavailable)

      const withdraw = (pair: Pair) => Effect.asVoid(unavailable(table.remove(keyOf(pair))))

      return Consents.of({ granted, grant, withdraw })
    }),
  )
}
