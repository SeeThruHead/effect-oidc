import { Context, Effect, Layer, Redacted, Schema } from "effect"
import { Signature } from "effect/crypto"
import { Jwt } from "effect/jose"
import type { ClaimSet } from "../account/Claims.ts"
import { KeyStore } from "../keys/KeyStore.ts"

export class SigningFailed extends Schema.TaggedError<
  SigningFailed,
  { readonly brand: unique symbol }
>()("SigningFailed", { cause: Schema.Defect() }) {}

export class TokenSigner extends Context.Service<
  TokenSigner,
  {
    readonly sign: (options: {
      readonly algorithm: string
      readonly type: string
      readonly claims: ClaimSet
    }) => Effect.Effect<string, SigningFailed>
  }
>()("@effect-oidc/provider/token/TokenSigner") {
  static readonly layer = Layer.effect(
    TokenSigner,
    Effect.gen(function* () {
      const keys = yield* KeyStore
      const signature = yield* Signature.Signature

      const sign = Effect.fn("TokenSigner.sign")(
        function* (options: {
          readonly algorithm: string
          readonly type: string
          readonly claims: ClaimSet
        }) {
          const key = yield* keys.signing(options.algorithm)
          const token = yield* Jwt.sign(Schema.JsonObject, options.claims, key, {
            typ: options.type,
          }).pipe(Effect.provideService(Signature.Signature, signature))

          return Redacted.value(token)
        },
        Effect.mapError((cause) => new SigningFailed({ cause })),
      )

      return TokenSigner.of({ sign })
    }),
  )
}
