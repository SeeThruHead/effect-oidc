import { Context, Effect, Layer, Redacted, Schema } from "effect"
import { Aead, SecureRandom } from "effect/crypto"
import { Jwe, Jwk } from "effect/jose"
import { Settings } from "../app/Settings.ts"

export const SealedBytes = Schema.String.pipe(Schema.brand("SealedBytes"))
export type SealedBytes = typeof SealedBytes.Type

export class SealFailed extends Schema.TaggedError<SealFailed, { readonly brand: unique symbol }>()(
  "SealFailed",
  { cause: Schema.Defect() },
) {}

const failed = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new SealFailed({ cause }))

export class Sealed extends Context.Service<
  Sealed,
  {
    readonly seal: (bytes: Redacted.Redacted<Uint8Array>) => Effect.Effect<SealedBytes, SealFailed>
    readonly open: (sealed: SealedBytes) => Effect.Effect<Redacted.Redacted<Uint8Array>, SealFailed>
  }
>()("@effect-oidc/product/Sealed") {
  static readonly layer = Layer.effect(
    Sealed,
    Effect.gen(function* () {
      const { wrappingKey } = yield* Settings
      const key = yield* Jwk.importSecret(
        Redacted.make({ kty: "oct" as const, k: Redacted.value(wrappingKey) }),
        "dir",
      )
      const crypto = yield* Effect.context<Aead.Aead | SecureRandom.SecureRandom>()

      const seal = Effect.fn("Sealed.seal")(
        function* (bytes: Redacted.Redacted<Uint8Array>) {
          const sealed = yield* Jwe.encrypt(Redacted.value(bytes), key, { typ: "product-secret" })

          return SealedBytes.make(Redacted.value(sealed))
        },
        Effect.provideContext(crypto),
        failed,
      )

      const open = Effect.fn("Sealed.open")(
        function* (sealed: SealedBytes) {
          const { plaintext } = yield* Jwe.decrypt(sealed, key)

          return Redacted.make(plaintext)
        },
        Effect.provideContext(crypto),
        failed,
      )

      return Sealed.of({ seal, open })
    }),
  )
}
