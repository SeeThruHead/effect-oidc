import { Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { Digest, Signature } from "effect/crypto"
import { Jws, Jwks } from "effect/jose"
import { AccountProvider, releasedClaims } from "../account/AccountProvider.ts"
import { type ClaimSet, pick, requestedClaims } from "../account/Claims.ts"
import type { Client } from "../client/Client.ts"
import { endsBy, type Grant } from "../grant/Grant.ts"
import {
  ClientId,
  SessionId,
  Subject,
  type AccessToken,
  type AuthorizationCode,
  type RefreshToken,
} from "../identifier/Ids.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import { InvalidRequest } from "../endpoint/OAuthError.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Subjects } from "../account/Subjects.ts"
import { TokenSigner } from "./TokenSigner.ts"

export class AccountGone extends Schema.TaggedError<
  AccountGone,
  { readonly brand: unique symbol }
>()("AccountGone", {}) {}

const isAccountGone = Schema.is(AccountGone)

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

const digestOf = (algorithm: string): Digest.Algorithm => {
  if (algorithm.endsWith("256")) return Digest.sha256
  if (algorithm.endsWith("384")) return Digest.sha384

  return Digest.sha512
}

const seconds = (at: DateTime.Utc): number => Math.floor(DateTime.toEpochMillis(at) / 1000)

const TYPE = "JWT"

const invalidHint = new InvalidRequest({ description: "id_token_hint is not valid" })

const defined = (values: Readonly<Record<string, Schema.Json | undefined>>): ClaimSet =>
  Object.fromEntries(
    Object.entries(values).flatMap(([name, value]) =>
      value === undefined ? [] : [[name, value] as const],
    ),
  )

const REFRESH_HASH = "urn:openid:params:jwt:claim:rt_hash"

export type Signed = {
  readonly client: Client
  readonly grant: Grant
  readonly accessToken?: AccessToken
  readonly code?: AuthorizationCode
  readonly refreshToken?: RefreshToken
  readonly claims?: ClaimSet
}

export class IdTokens extends Context.Service<
  IdTokens,
  {
    readonly sign: (signed: Signed) => Effect.Effect<string, AccountGone | IdTokenUnavailable>
    readonly verifyHint: (hint: string) => Effect.Effect<VerifiedHint, InvalidRequest>
  }
>()("@effect-oidc/provider/token/IdTokens") {
  static readonly layer = Layer.effect(
    IdTokens,
    Effect.gen(function* () {
      const { issuer, lifetimes, scopes } = yield* ProviderConfig
      const keys = yield* KeyStore
      const secrets = yield* Secrets
      const accounts = yield* AccountProvider
      const subjects = yield* Subjects
      const signer = yield* TokenSigner
      const signature = yield* Signature.Signature

      const hashOf = (digest: Digest.Algorithm, text: string | undefined) =>
        text === undefined ? Effect.undefined : secrets.halfHash(digest, text)

      const sign = Effect.fn("IdTokens.sign")(
        function* (options: Signed) {
          const { client, grant } = options
          const { signIn } = grant
          if (signIn === undefined) return yield* new AccountGone()

          const account = yield* accounts.find(signIn.account)
          if (Option.isNone(account)) return yield* new AccountGone()

          const now = yield* DateTime.now
          const issuedAt = seconds(now)
          const subject = yield* subjects.of(client, signIn.account)
          const digest = digestOf(client.idTokenAlgorithm)
          const hashes = {
            at_hash: yield* hashOf(digest, options.accessToken),
            c_hash: yield* hashOf(digest, options.code),
            [REFRESH_HASH]: yield* hashOf(digest, options.refreshToken),
          }
          const alone = options.accessToken === undefined && options.code === undefined
          const names = [
            ...requestedClaims(grant.claims, "id_token"),
            ...(alone ? releasedClaims(account.value, grant.scopes, scopes) : []),
          ]
          const claims = {
            ...pick(account.value.claims, names),
            ...options.claims,
            ...defined({
              nonce: grant.generation === 0 ? grant.nonce : undefined,
              acr: signIn.acr,
              amr: signIn.amr,
              sid: grant.session,
              ...hashes,
            }),
            iss: issuer,
            sub: subject,
            aud: client.id,
            iat: issuedAt,
            exp: seconds(endsBy(grant, DateTime.addDuration(now, lifetimes.idToken))),
            auth_time: seconds(signIn.at),
          }

          return yield* signer.sign({
            algorithm: client.idTokenAlgorithm,
            type: TYPE,
            claims,
          })
        },
        Effect.mapError((error) =>
          isAccountGone(error) ? error : new IdTokenUnavailable({ cause: error }),
        ),
      )

      const verifyHint = Effect.fn("IdTokens.verifyHint")(
        function* (hint: string) {
          const { payload, protectedHeader } = yield* Jws.verifyWithKeySet(hint, {
            algorithms: yield* keys.algorithms,
          }).pipe(
            Effect.provideService(Jwks.Jwks, Jwks.Jwks.of({ resolve: keys.resolve })),
            Effect.provideService(Signature.Signature, signature),
          )
          const claims = yield* decodeHint(new TextDecoder().decode(payload))
          if (claims.iss !== issuer || protectedHeader.typ !== TYPE) return yield* invalidHint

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
