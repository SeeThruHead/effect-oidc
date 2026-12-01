import { DpopNonceRequired } from "../../endpoint/OAuthError.ts"
import type { RecordsError } from "../../storage/Records.ts"
import { Secrets } from "../../storage/Secrets.ts"
import * as Table from "../../storage/Table.ts"
import { Context, DateTime, Effect, Layer, Option, Schema } from "effect"

const WINDOW_MILLIS = 300_000

export class Nonces extends Context.Service<
  Nonces,
  {
    readonly check: (
      given: string | undefined,
    ) => Effect.Effect<void, DpopNonceRequired | RecordsError>
  }
>()("@effect-oidc/provider/key-bound-tokens/Nonces") {
  static readonly layerOff = Layer.succeed(Nonces, Nonces.of({ check: () => Effect.void }))

  static readonly layer = Layer.effect(
    Nonces,
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const table = yield* Table.make("dpop-nonces", Schema.Struct({ nonce: Schema.String }))

      const nonceOf = (window: number) =>
        Effect.map(
          table.find(`${window}`),
          Option.map(({ nonce }) => nonce),
        )

      const current = Effect.fnUntraced(function* (
        window: number,
      ): Effect.fn.Return<string, RecordsError> {
        const found = yield* nonceOf(window)
        if (Option.isSome(found)) return found.value

        const nonce = yield* secrets.mint((text) => text)
        const expiresAt = DateTime.makeUnsafe((window + 2) * WINDOW_MILLIS)
        yield* table.insert(`${window}`, { nonce }, { expiresAt })

        return yield* current(window)
      })

      const check = Effect.fn("Nonces.check")(function* (given: string | undefined) {
        const now = yield* DateTime.now
        const window = Math.floor(DateTime.toEpochMillis(now) / WINDOW_MILLIS)
        const nonce = yield* current(window)
        if (given === nonce) return

        const previous = yield* nonceOf(window - 1)
        if (Option.isSome(previous) && previous.value === given) return

        return yield* new DpopNonceRequired({
          description: "the DPoP proof needs the nonce given here",
          nonce,
        })
      })

      return Nonces.of({ check })
    }),
  )
}
