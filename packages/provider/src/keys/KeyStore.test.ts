import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Redacted, Schema } from "effect"
import { Jwk, Jwks, Jwt } from "effect/jose"
import { KeyStore } from "./KeyStore.ts"

const generated = Effect.fnUntraced(function* (algorithm: Jwk.AsymmetricAlgorithm, kid?: string) {
  const { privateKey } = yield* Jwk.generateKeyPair({ algorithm })
  const { kid: _, ...bare } = Redacted.value(privateKey)

  return {
    algorithm,
    privateKey: Redacted.make<Jwk.PrivateJwk>(kid === undefined ? bare : { ...bare, kid }),
  }
})

const signedBy = Effect.fnUntraced(function* (algorithm: string) {
  const store = yield* KeyStore
  const key = yield* store.signing(algorithm)
  const token = yield* Jwt.sign(Schema.JsonObject, { sub: "ada" }, key, {})

  return { key, token: Redacted.value(token) }
})

const verified = Effect.fnUntraced(function* (token: string, algorithm: Jwk.AsymmetricAlgorithm) {
  const { resolve } = yield* KeyStore

  return yield* Jwt.verifyWithKeySet(Schema.JsonObject, token, { algorithms: [algorithm] }).pipe(
    Effect.provideService(Jwks.Jwks, Jwks.Jwks.of({ resolve })),
    Effect.isSuccess,
  )
})

const PRIVATE = ["d", "p", "q", "dp", "dq", "qi"]

const algorithms = ["RS256", "ES256", "EdDSA"] as const

describe("a key store", () => {
  it.effect.each(algorithms)(
    "signs with a key of %s, publishes it without its private part, and finds it again",
    Effect.fn(
      function* (algorithm) {
        const store = yield* KeyStore
        const { key, token } = yield* signedBy(algorithm)
        const published = yield* store.published
        const own = published.find(({ alg }) => alg === algorithm)

        assert.strictEqual(key.algorithm, algorithm)
        assert.deepStrictEqual([own?.kid, own?.use], [key.kid, "sig"])
        PRIVATE.map((name) => assert.notProperty(own, name))
        assert.isTrue(yield* verified(token, algorithm))
      },
      Effect.provide(KeyStore.layerGenerated(algorithms).pipe(Layer.provideMerge(BunCrypto.layer))),
    ),
  )

  it.effect("names a key by its thumbprint unless it has a name", () =>
    Effect.gen(function* () {
      const named = yield* generated("ES256", "my key")
      const unnamed = yield* generated("ES256")
      const kids = yield* Effect.forEach([named, unnamed], (key) =>
        KeyStore.pipe(
          Effect.flatMap((store) => store.signing("ES256")),
          Effect.map(({ kid }) => kid),
          Effect.provide(KeyStore.layerStatic([key])),
        ),
      )

      assert.strictEqual(kids[0], "my key")
      assert.match(kids[1] ?? "", /^[A-Za-z0-9_-]{43}$/)
    }).pipe(Effect.provide(BunCrypto.layer)),
  )

  it.effect("signs with the first key of an algorithm, and publishes every one", () =>
    Effect.gen(function* () {
      const one = yield* generated("ES256", "one")
      const two = yield* generated("ES256", "two")
      const [key, published, offered] = yield* KeyStore.pipe(
        Effect.flatMap((store) =>
          Effect.all([store.signing("ES256"), store.published, store.algorithms]),
        ),
        Effect.provide(KeyStore.layerStatic([one, two])),
      )

      assert.strictEqual(key.kid, "one")
      assert.deepStrictEqual(
        published.map(({ kid }) => kid),
        ["one", "two"],
      )
      assert.deepStrictEqual(offered, ["ES256"])
    }).pipe(Effect.provide(BunCrypto.layer)),
  )

  it.effect("has no key for an algorithm it was not given", () =>
    Effect.gen(function* () {
      const store = yield* KeyStore
      const error = yield* Effect.flip(store.signing("RS256"))

      assert.strictEqual(error._tag, "NoSigningKey")
      assert.deepInclude(error, { algorithm: "RS256" })
    }).pipe(
      Effect.provide(KeyStore.layerGenerated(["ES256"]).pipe(Layer.provide(BunCrypto.layer))),
    ),
  )
})
