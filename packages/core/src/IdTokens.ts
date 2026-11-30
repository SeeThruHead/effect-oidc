import { Context, DateTime, Duration, Effect, Layer, Option, Redacted, Schema } from "effect"
import { Digest, Signature } from "effect/crypto"
import { Jws, Jwks, Jwt, type Jwk } from "effect/jose"
import { AccountProvider } from "./AccountProvider.ts"
import { type ClaimSet, pick, requestedClaims } from "./Claims.ts"
import type { Client } from "./Client.ts"
import type { Grant } from "./Grant.ts"
import { ClientId, SessionId, Subject, type AccessToken } from "./Ids.ts"
import { KeyStore } from "./KeyStore.ts"
import { InvalidRequest } from "./OAuthError.ts"
import { ProviderConfig } from "./ProviderConfig.ts"
import { Secrets } from "./Secrets.ts"
import { Subjects } from "./Subjects.ts"

export class AccountGone extends Schema.TaggedError<
  AccountGone,
  { readonly brand: unique symbol }
>()("AccountGone", {}) {}

export class IdTokenUnavailable extends Schema.TaggedError<
  IdTokenUnavailable,
  { readonly brand: unique symbol }
>()("IdTokenUnavailable", { cause: Schema.Defect() }) {}

const Hint = Schema.fromJsonString(
  Schema.Struct({
    iss: Schema.String,
    sub: Subject,
    aud: ClientId,
    sid: Schema.optionalKey(SessionId),
  }),
)

const decodeHint = Schema.decodeEffect(Hint)

export type VerifiedHint = {
  readonly subject: Subject
  readonly client: ClientId
  readonly session: Option.Option<SessionId>
}

const digestOf = (algorithm: Jwk.AsymmetricAlgorithm): Digest.Algorithm => {
  if (algorithm.endsWith("256")) return Digest.sha256
  if (algorithm.endsWith("384")) return Digest.sha384

  return Digest.sha512
}

const seconds = (at: DateTime.Utc): number => Math.floor(DateTime.toEpochMillis(at) / 1000)

const invalidHint = new InvalidRequest({ description: "id_token_hint is not valid" })

const defined = (values: Readonly<Record<string, Schema.Json | undefined>>): ClaimSet =>
  Object.fromEntries(
    Object.entries(values).flatMap(([name, value]) =>
      value === undefined ? [] : [[name, value] as const],
    ),
  )

export class IdTokens extends Context.Service<
  IdTokens,
  {
    readonly sign: (options: {
      readonly client: Client
      readonly grant: Grant
      readonly accessToken: AccessToken
    }) => Effect.Effect<string, AccountGone | IdTokenUnavailable>
    readonly verifyHint: (hint: string) => Effect.Effect<VerifiedHint, InvalidRequest>
  }
>()("@effect-oidc/core/IdTokens") {
  static readonly layer = Layer.effect(
    IdTokens,
    Effect.gen(function* () {
      const { issuer, lifetimes } = yield* ProviderConfig
      const keys = yield* KeyStore
      const secrets = yield* Secrets
      const accounts = yield* AccountProvider
      const subjects = yield* Subjects
      const signature = yield* Signature.Signature

      const sign = Effect.fn("IdTokens.sign")(
        function* (options: {
          readonly client: Client
          readonly grant: Grant
          readonly accessToken: AccessToken
        }) {
          const { client, grant } = options
          const account = yield* accounts.find(grant.signIn.account)
          if (Option.isNone(account)) return yield* new AccountGone()

          const key = yield* keys.signing(client.idTokenAlgorithm)
          const now = yield* DateTime.now
          const issuedAt = seconds(now)
          const subject = yield* subjects.of(client, grant.signIn.account)
          const accessTokenHash = yield* secrets.halfHash(
            digestOf(key.algorithm),
            options.accessToken,
          )
          const claims = {
            ...pick(account.value.claims, requestedClaims(grant.claims, "id_token")),
            ...defined({
              nonce: grant.generation === 0 ? grant.nonce : undefined,
              acr: grant.signIn.acr,
              amr: grant.signIn.amr,
              sid: grant.session,
            }),
            iss: issuer,
            sub: subject,
            aud: client.id,
            iat: issuedAt,
            exp: issuedAt + Duration.toSeconds(lifetimes.idToken),
            auth_time: seconds(grant.signIn.at),
            at_hash: accessTokenHash,
          }
          const token = yield* Jwt.sign(Schema.JsonObject, claims, key, { typ: "JWT" }).pipe(
            Effect.provideService(Signature.Signature, signature),
          )

          return Redacted.value(token)
        },
        Effect.mapError((error) =>
          error._tag === "AccountGone" ? error : new IdTokenUnavailable({ cause: error }),
        ),
      )

      const verifyHint = Effect.fn("IdTokens.verifyHint")(
        function* (hint: string) {
          const { payload } = yield* Jws.verifyWithKeySet(hint, {
            algorithms: yield* keys.algorithms,
          }).pipe(
            Effect.provideService(Jwks.Jwks, Jwks.Jwks.of({ resolve: keys.resolve })),
            Effect.provideService(Signature.Signature, signature),
          )
          const claims = yield* decodeHint(new TextDecoder().decode(payload))
          if (claims.iss !== issuer) return yield* invalidHint

          return {
            subject: claims.sub,
            client: claims.aud,
            session: Option.fromUndefinedOr(claims.sid),
          }
        },
        Effect.mapError(() => invalidHint),
      )

      return IdTokens.of({ sign, verifyHint })
    }),
  )
}
