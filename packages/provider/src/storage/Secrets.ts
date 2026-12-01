import { Context, Effect, Layer } from "effect"
import { Digest, SecureRandom } from "effect/crypto"
import { Base64Url } from "effect/encoding"
import { SecretHash } from "../identifier/Ids.ts"

const SECRET_BYTES = 32

const bytesOf = (text: string): Uint8Array => new TextEncoder().encode(text)

export class Secrets extends Context.Service<
  Secrets,
  {
    readonly mint: <A extends string>(make: (text: string) => A) => Effect.Effect<A>
    readonly mintId: <A extends string>(make: (text: string) => A) => Effect.Effect<A>
    readonly hash: (secret: string) => Effect.Effect<SecretHash>
    readonly halfHash: (algorithm: Digest.Algorithm, text: string) => Effect.Effect<string>
  }
>()("@effect-oidc/provider/storage/Secrets") {
  static readonly layer = Layer.effect(
    Secrets,
    Effect.gen(function* () {
      const digest = yield* Digest.Digest
      const secureRandom = yield* SecureRandom.SecureRandom

      const mint = <A extends string>(make: (text: string) => A) =>
        Effect.map(secureRandom.randomBytes(SECRET_BYTES), (bytes) => make(Base64Url.encode(bytes)))

      const mintId = <A extends string>(make: (text: string) => A) =>
        Effect.map(secureRandom.uuidV7(), make)

      const hash = Effect.fnUntraced(function* (secret: string) {
        const bytes = yield* digest.digest(Digest.sha256, bytesOf(secret))

        return SecretHash.make(Base64Url.encode(bytes))
      })

      const halfHash = Effect.fnUntraced(function* (algorithm: Digest.Algorithm, text: string) {
        const bytes = yield* digest.digest(algorithm, bytesOf(text))

        return Base64Url.encode(bytes.slice(0, bytes.length / 2))
      })

      return Secrets.of({ mint, mintId, hash, halfHash })
    }),
  )
}
