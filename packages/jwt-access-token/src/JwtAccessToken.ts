import { AccessTokenFormats, type AccessTokenFormat } from "@effect-oidc/core/AccessTokenFormats"
import type { Client } from "@effect-oidc/core/Client"
import type { Grant, SignIn } from "@effect-oidc/core/Grant"
import { AccessToken } from "@effect-oidc/core/Ids"
import { orServerError } from "@effect-oidc/core/OAuthError"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Secrets } from "@effect-oidc/core/Secrets"
import { Subjects } from "@effect-oidc/core/Subjects"
import { TokenSigner } from "@effect-oidc/core/TokenSigner"
import { DateTime, Effect, Layer, Option, Schema } from "effect"

const DEFAULT_ALGORITHM = "RS256"

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ access_token_format: Schema.Literal("jwt") }),
)

const decodeToken = Schema.decodeEffect(AccessToken)

const seconds = (at: DateTime.Utc): number => Math.floor(DateTime.toEpochMillis(at) / 1000)

const authenticationOf = ({ acr, amr, at }: SignIn) => ({
  auth_time: seconds(at),
  ...(acr === undefined ? {} : { acr }),
  ...(amr === undefined ? {} : { amr }),
})

export type Options = { readonly algorithm?: string; readonly audience?: string }

export const layer = ({ algorithm = DEFAULT_ALGORITHM, audience }: Options = {}) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const formats = yield* AccessTokenFormats
      const secrets = yield* Secrets
      const signer = yield* TokenSigner
      const subjects = yield* Subjects

      const aboutPerson = Effect.fnUntraced(function* (client: Client, { signIn }: Grant) {
        if (signIn === undefined) return { sub: client.id }

        return { ...authenticationOf(signIn), sub: yield* subjects.of(client, signIn.account) }
      })

      const format: AccessTokenFormat = Effect.fn("JwtAccessToken.format")(function* (options) {
        const { client, claims, grant, scopes } = options
        if (Option.isNone(decodeSettings(client.metadata))) return Option.none()

        const token = yield* signer.sign({
          algorithm,
          type: "at+jwt",
          claims: {
            aud: audience ?? issuer,
            ...claims,
            ...(yield* aboutPerson(client, grant)),
            iss: issuer,
            client_id: client.id,
            scope: scopes.join(" "),
            iat: seconds(options.issuedAt),
            exp: seconds(options.expiresAt),
            jti: yield* secrets.mintId((text) => text),
          },
        })

        return yield* Effect.asSome(decodeToken(token))
      }, orServerError)

      yield* formats.add("jwt", format)
    }),
  )
