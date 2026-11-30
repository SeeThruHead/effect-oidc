import type { Client } from "@effect-oidc/core/Client"
import { Effect, Schema } from "effect"
import { Signature } from "effect/crypto"
import { Jwk, Jws, Jwks, Jwt } from "effect/jose"
import { ClientKeys, sourceOf, type KeySource } from "./ClientKeys.ts"

export class ClientJwtInvalid extends Schema.TaggedError<
  ClientJwtInvalid,
  { readonly brand: unique symbol }
>()("ClientJwtInvalid", { cause: Schema.Defect() }) {}

export const algorithms: ReadonlyArray<Jwk.AsymmetricAlgorithm> = Jwk.AsymmetricAlgorithm.literals

const decodeClaims = Schema.decodeEffect(Schema.fromJsonString(Schema.JsonObject))

export const makeSourceVerifier = Effect.gen(function* () {
  const keys = yield* ClientKeys
  const signature = yield* Signature.Signature

  return Effect.fn("ClientJwt.verify")(
    function* (source: KeySource, token: string, allowed: ReadonlyArray<Jwk.AsymmetricAlgorithm>) {
      const { protectedHeader } = yield* Jwt.decodeUnverified(token)
      const jwks = yield* keys.from(source, protectedHeader.kid)
      const { payload } = yield* Jws.verifyWithKeySet(token, { algorithms: allowed }).pipe(
        Effect.provideService(Jwks.Jwks, jwks),
        Effect.provideService(Signature.Signature, signature),
      )

      return yield* decodeClaims(new TextDecoder().decode(payload))
    },
    Effect.mapError((cause) => new ClientJwtInvalid({ cause })),
  )
})

export const makeVerifier = Effect.map(
  makeSourceVerifier,
  (verify) => (client: Client, token: string, allowed: ReadonlyArray<Jwk.AsymmetricAlgorithm>) =>
    verify(sourceOf(client), token, allowed),
)
