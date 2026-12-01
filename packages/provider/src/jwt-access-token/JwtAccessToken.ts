import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { AccessTokenFormats, type AccessTokenFormat } from "../token/AccessTokenFormats.ts"
import type { Client } from "../client/Client.ts"
import type { Grant, SignIn } from "../grant/Grant.ts"
import { AccessToken } from "../identifier/Ids.ts"
import { orServerError } from "../endpoint/OAuthError.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Subjects } from "../account/Subjects.ts"
import { TokenSigner } from "../token/TokenSigner.ts"
import { Context, DateTime, Effect, Option, Schema } from "effect"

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

export class JwtAccessToken extends Context.Service<JwtAccessToken, Feature>()(
  "@effect-oidc/provider/jwt-access-token/JwtAccessToken",
) {
  static readonly layer = ({ algorithm = DEFAULT_ALGORITHM, audience }: Options = {}) =>
    Features.layer(
      JwtAccessToken,
      Effect.gen(function* () {
        const { issuer } = yield* ProviderConfig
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

        return [AccessTokenFormats.entry("jwt", format)]
      }),
    )
}
