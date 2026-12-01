import { Array, Context, Effect, Layer, Record } from "effect"
import { Scope } from "../identifier/Ids.ts"
import { ProviderConfig, type ScopeClaims } from "../configuration/ProviderConfig.ts"
import * as Registry from "../registry/Registry.ts"

const merged = (all: ScopeClaims, each: ScopeClaims): ScopeClaims => ({ ...all, ...each, ...all })

export class Scopes extends Context.Service<
  Scopes,
  {
    readonly sources: Registry.Registry<Effect.Effect<ScopeClaims>>
    readonly known: Effect.Effect<ScopeClaims>
    readonly names: Effect.Effect<ReadonlyArray<Scope>>
  }
>()("@effect-oidc/provider/account/Scopes") {
  static readonly layer = Layer.effect(
    Scopes,
    Effect.gen(function* () {
      const config = yield* ProviderConfig
      const sources = yield* Registry.make<Effect.Effect<ScopeClaims>>("Scopes")

      const known = Effect.gen(function* () {
        const all = yield* sources.all
        const found = yield* Effect.all(all)

        return Array.reduce(found, config.scopes, merged)
      })
      const names = Effect.map(known, (claims) =>
        Record.keys(claims).map((name) => Scope.make(name)),
      )

      return Scopes.of({ sources, known, names })
    }),
  )
}
