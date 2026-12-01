import { isType } from "../../internal/MediaType.ts"
import {
  InvalidDpopProof,
  type DpopNonceRequired,
  type ServerError,
  orServerError,
} from "../../endpoint/OAuthError.ts"
import { Secrets } from "../../storage/Secrets.ts"
import * as Table from "../../storage/Table.ts"
import { Context, DateTime, Duration, Effect, Layer, Schema } from "effect"
import { Digest, Signature } from "effect/crypto"
import { Jwk, Jws, Jwt } from "effect/jose"
import { Nonces } from "./Nonces.ts"

const TYPE = "dpop+jwt"

const OLDEST_SECONDS = 60

const AHEAD_SECONDS = 10

const FORGOTTEN_AFTER = Duration.minutes(5)

export const algorithms: ReadonlyArray<Jwk.AsymmetricAlgorithm> = [
  "ES256",
  "ES384",
  "ES512",
  "EdDSA",
  "PS256",
  "PS384",
  "PS512",
  "RS256",
]

export const Thumbprint = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{43}$/)).pipe(
  Schema.brand("Thumbprint"),
)
export type Thumbprint = typeof Thumbprint.Type

const decodeHeader = Schema.decodeUnknownEffect(
  Schema.Struct({
    typ: Schema.String,
    alg: Jwk.AsymmetricAlgorithm,
    jwk: Jwk.PublicJwk,
  }),
)

const decodeClaims = Schema.decodeEffect(
  Schema.fromJsonString(
    Schema.Struct({
      jti: Schema.NonEmptyString.check(Schema.isMaxLength(512)),
      htm: Schema.String,
      htu: Schema.String,
      iat: Schema.Finite,
      ath: Schema.optionalKey(Schema.String),
      nonce: Schema.optionalKey(Schema.String),
    }),
  ),
)
type Claims = Effect.Success<ReturnType<typeof decodeClaims>>

export type Expected = {
  readonly method: string
  readonly url: string
  readonly token?: string
}

const invalid = new InvalidDpopProof({ description: "the DPoP proof is not valid" })

const pageOf = (url: string): string => {
  const { origin, pathname } = new URL(url)

  return `${origin}${pathname}`
}

const isForHere = ({ htm, htu }: Claims, { method, url }: Expected): boolean =>
  htm === method && URL.canParse(htu) && pageOf(htu) === pageOf(url)

const isRecent = ({ iat }: Claims, now: number): boolean =>
  iat >= now - OLDEST_SECONDS && iat <= now + AHEAD_SECONDS

export class Proofs extends Context.Service<
  Proofs,
  {
    readonly verify: (
      proof: string,
      expected: Expected,
    ) => Effect.Effect<Thumbprint, DpopNonceRequired | InvalidDpopProof | ServerError>
  }
>()("@effect-oidc/provider/key-bound-tokens/Proofs") {
  static readonly layer = (offered: ReadonlyArray<Jwk.AsymmetricAlgorithm>) =>
    Layer.effect(
      Proofs,
      Effect.gen(function* () {
        const digest = yield* Digest.Digest
        const nonces = yield* Nonces
        const secrets = yield* Secrets
        const signature = yield* Signature.Signature
        const used = yield* Table.make("dpop-proofs", Schema.Struct({}))

        const opened = Effect.fnUntraced(
          function* (proof: string) {
            const { protectedHeader } = yield* Jwt.decodeUnverified(proof)
            const { alg, jwk, typ } = yield* decodeHeader(protectedHeader)
            if (!offered.includes(alg) || !isType(typ, TYPE)) return yield* invalid

            const key = yield* Jwk.importPublic(jwk, alg)
            const { payload } = yield* Jws.verify(proof, key)
            const claims = yield* decodeClaims(new TextDecoder().decode(payload))
            const thumbprint = yield* Jwk.thumbprint(jwk)

            return { claims, thumbprint: Thumbprint.make(thumbprint) }
          },
          Effect.provideService(Signature.Signature, signature),
          Effect.provideService(Digest.Digest, digest),
          Effect.mapError(() => invalid),
        )

        const isOver = Effect.fnUntraced(function* ({ ath }: Claims, token: string | undefined) {
          if (token === undefined) return true

          const expected = yield* secrets.hash(token)

          return ath === expected
        })

        const isFirstUse = Effect.fnUntraced(function* (thumbprint: Thumbprint, { jti }: Claims) {
          const now = yield* DateTime.now
          const key = yield* secrets.hash(`${thumbprint} ${jti}`)
          const expiresAt = DateTime.addDuration(now, FORGOTTEN_AFTER)

          return yield* used.insert(key, {}, { expiresAt })
        })

        const verify = Effect.fn("Proofs.verify")(function* (proof: string, expected: Expected) {
          const { claims, thumbprint } = yield* opened(proof)
          const now = yield* DateTime.now
          if (!isForHere(claims, expected)) return yield* invalid
          if (!isRecent(claims, DateTime.toEpochMillis(now) / 1000)) return yield* invalid
          if (!(yield* isOver(claims, expected.token))) return yield* invalid

          yield* nonces.check(claims.nonce)
          if (!(yield* isFirstUse(thumbprint, claims))) return yield* invalid

          return thumbprint
        }, orServerError)

        return Proofs.of({ verify })
      }),
    )
}
