import { Array, Context, Effect, Layer, Option, Record, Schema } from "effect"
import type { ClaimSet } from "../account/Claims.ts"
import type { Call, Scheme } from "../endpoint/Endpoint.ts"
import type { AccessToken } from "../identifier/Ids.ts"
import type { ServerError, TokenNonceRequired } from "../endpoint/OAuthError.ts"
import * as Feature from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"

export const Bound = Schema.Record(Schema.String, Schema.String)
export type Bound = typeof Bound.Type

export type Use = {
  readonly call: Call
  readonly scheme: Scheme
  readonly token: AccessToken
  readonly url: string
}

export type ConfirmationError = ServerError | TokenNonceRequired

export type Confirmation = {
  readonly scheme: Scheme
  readonly confirms: (value: string, use: Use) => Effect.Effect<boolean, ConfirmationError>
}

const decodeBound = Schema.decodeUnknownOption(Bound)

const boundIn = (claims: ClaimSet): Bound =>
  Option.getOrElse(decodeBound(claims["cnf"]), () => ({}))

export const ConfirmationKinds = Feature.slot<Confirmation>("Confirmations")

export class Confirmations extends Context.Service<
  Confirmations,
  {
    readonly schemeOf: (bound: Bound) => Effect.Effect<Scheme>
    readonly schemeFor: (claims: ClaimSet) => Effect.Effect<Scheme>
    readonly allow: (claims: ClaimSet, use: Use) => Effect.Effect<boolean, ConfirmationError>
  }
>()("@effect-oidc/provider/token/Confirmations") {
  static readonly layer = Layer.effect(
    Confirmations,
    Effect.gen(function* () {
      const kinds = yield* Features.view(ConfirmationKinds)

      const schemeOf = Effect.fnUntraced(function* (bound: Bound) {
        const found = yield* Effect.forEach(Record.keys(bound), kinds.find)
        const schemes = Array.getSomes(found).map(({ scheme }) => scheme)

        return schemes.find((scheme) => scheme !== "Bearer") ?? "Bearer"
      })

      const confirms = Effect.fnUntraced(function* (name: string, value: string, use: Use) {
        const confirmation = yield* kinds.find(name)
        if (Option.isNone(confirmation)) return false

        return yield* confirmation.value.confirms(value, use)
      })

      const allow = Effect.fn("Confirmations.allow")(function* (claims: ClaimSet, use: Use) {
        const bound = boundIn(claims)
        const scheme = yield* schemeOf(bound)
        if (scheme !== use.scheme) return false

        return yield* Effect.forEach(Record.toEntries(bound), ([name, value]) =>
          confirms(name, value, use),
        ).pipe(Effect.map((all) => all.every((isConfirmed) => isConfirmed)))
      })

      return Confirmations.of({
        schemeOf,
        schemeFor: (claims) => schemeOf(boundIn(claims)),
        allow,
      })
    }),
  )
}
