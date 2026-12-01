import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Schema } from "effect"
import { Jwks, Jwt } from "effect/jose"
import { KeyStore } from "../keys/KeyStore.ts"
import { TokenSigner } from "./TokenSigner.ts"

const Live = TokenSigner.layer.pipe(
  Layer.provideMerge(KeyStore.layerGenerated(["ES256", "EdDSA"])),
  Layer.provideMerge(BunCrypto.layer),
)

layer(Live)("a signed token", (it) => {
  it.effect.each(["ES256", "EdDSA"] as const)(
    "of %s says what it was told, under its type",
    Effect.fn(function* (algorithm) {
      const signer = yield* TokenSigner
      const keys = yield* KeyStore
      const key = yield* keys.signing(algorithm)
      const token = yield* signer.sign({ algorithm, type: "at+jwt", claims: { a: [1, null] } })
      const { protectedHeader } = yield* Jwt.decodeUnverified(token)
      const { claims } = yield* Jwt.verifyWithKeySet(Schema.JsonObject, token, {
        algorithms: [algorithm],
      }).pipe(Effect.provideService(Jwks.Jwks, Jwks.Jwks.of({ resolve: keys.resolve })))

      assert.deepInclude(protectedHeader, { alg: algorithm, typ: "at+jwt" })
      assert.strictEqual(protectedHeader.kid, key.kid)
      assert.deepStrictEqual(claims, { a: [1, null] })
    }),
  )

  it.effect("is not made without a key", () =>
    Effect.gen(function* () {
      const signer = yield* TokenSigner
      const error = yield* Effect.flip(signer.sign({ algorithm: "RS256", type: "JWT", claims: {} }))

      assert.strictEqual(error._tag, "SigningFailed")
    }),
  )
})
