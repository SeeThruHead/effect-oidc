import { Effect, Redacted, Schema } from "effect"
import { Jwk, Jwt } from "effect/jose"

const encodeKey = Schema.encodeEffect(Schema.toCodecJson(Jwk.PublicJwk))

export const keyPair = Effect.fnUntraced(function* (
  kid: string,
  algorithm: Jwk.AsymmetricAlgorithm = "ES256",
) {
  const pair = yield* Jwk.generateKeyPair({ algorithm, kid })
  const signing = yield* Jwk.importPrivate(pair.privateKey, algorithm)
  const published = yield* encodeKey(pair.publicKey)

  return { signing, published, jwks: { keys: [published] } }
})

export const signed = Effect.fnUntraced(function* (
  key: Jwk.PrivateKey,
  claims: Schema.JsonObject,
  header: { readonly typ?: string } = {},
) {
  const token = yield* Jwt.sign(Schema.JsonObject, claims, key, header)

  return Redacted.value(token)
})

export const ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

export const asserted = (token: string) => ({
  client_assertion_type: ASSERTION,
  client_assertion: token,
})
