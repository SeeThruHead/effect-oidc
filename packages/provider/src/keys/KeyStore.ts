import { Array, Context, Effect, Layer, Option, Redacted, Schema } from "effect"

import { Jwk, Jwks } from "effect/jose"

export class NoSigningKey extends Schema.TaggedError<
  NoSigningKey,
  { readonly brand: unique symbol }
>()("NoSigningKey", { algorithm: Schema.String }) {}

type Entry = { readonly signing: Jwk.PrivateKey; readonly published: Jwk.PublicJwk }

const publicPart = (jwk: Jwk.PrivateJwk): Jwk.PublicJwk => {
  switch (jwk.kty) {
    case "RSA":
      return { kty: jwk.kty, n: jwk.n, e: jwk.e }
    case "EC":
      return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }
    case "OKP":
      return { kty: jwk.kty, crv: jwk.crv, x: jwk.x }
  }
}

const importEntry = Effect.fnUntraced(function* (pair: {
  readonly algorithm: Jwk.AsymmetricAlgorithm
  readonly privateKey: Redacted.Redacted<Jwk.PrivateJwk>
}) {
  const jwk = Redacted.value(pair.privateKey)
  const kid = jwk.kid ?? (yield* Jwk.thumbprint(publicPart(jwk)))
  const named = Redacted.make({ ...jwk, kid, alg: pair.algorithm })
  const signing = yield* Jwk.importPrivate(named, pair.algorithm)
  const entry: Entry = {
    signing,
    published: { ...publicPart(jwk), kid, alg: pair.algorithm, use: "sig" },
  }

  return entry
})

export type SigningKey = {
  readonly algorithm: Jwk.AsymmetricAlgorithm
  readonly privateKey: Redacted.Redacted<Jwk.PrivateJwk>
}

export class KeyStore extends Context.Service<
  KeyStore,
  {
    readonly algorithms: Effect.Effect<ReadonlyArray<Jwk.AsymmetricAlgorithm>>
    readonly signing: (algorithm: string) => Effect.Effect<Jwk.PrivateKey, NoSigningKey>
    readonly published: Effect.Effect<ReadonlyArray<Jwk.PublicJwk>>
    readonly resolve: Jwks.Jwks["Service"]["resolve"]
  }
>()("@effect-oidc/provider/keys/KeyStore") {
  static readonly layerStatic = (keys: ReadonlyArray<SigningKey>) =>
    Layer.effect(
      KeyStore,
      Effect.gen(function* () {
        const entries = yield* Effect.forEach(keys, importEntry)
        const published = entries.map((entry) => entry.published)
        const jwks = yield* Jwks.makeLocal({ keys: published })

        const signing = Effect.fnUntraced(function* (algorithm: string) {
          const entry = Array.findFirst(entries, (each) => each.signing.algorithm === algorithm)
          if (Option.isNone(entry)) return yield* new NoSigningKey({ algorithm })

          return entry.value.signing
        })

        return KeyStore.of({
          algorithms: Effect.succeed(Array.dedupe(keys.map((key) => key.algorithm))),
          signing,
          published: Effect.succeed(published),
          resolve: jwks.resolve,
        })
      }),
    )

  static readonly layerGenerated = (algorithms: ReadonlyArray<Jwk.AsymmetricAlgorithm>) =>
    Layer.unwrap(
      Effect.map(
        Effect.forEach(algorithms, (algorithm) =>
          Effect.map(Jwk.generateKeyPair({ algorithm }), ({ privateKey }) => ({
            algorithm,
            privateKey,
          })),
        ),
        KeyStore.layerStatic,
      ),
    )
}
