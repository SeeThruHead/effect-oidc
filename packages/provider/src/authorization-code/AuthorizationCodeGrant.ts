import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { Grants } from "../grant/Grants.ts"
import { AuthorizationCode, CodeVerifier } from "../identifier/Ids.ts"
import { InvalidGrant, orServerError } from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { GrantTypes, type GrantType } from "../token/TokenEndpoint.ts"
import { TokenIssuer } from "../token/TokenIssuer.ts"
import { Context, Effect, Option, Schema } from "effect"

const decodeRequest = Parameters.decode(
  Schema.Struct({
    code: Schema.String,
    redirect_uri: Schema.String,
    code_verifier: Schema.optionalKey(CodeVerifier),
  }),
)

const decodeCode = Schema.decodeEffect(AuthorizationCode)

const invalidGrant = new InvalidGrant({ description: "the authorization code is not valid" })

export class AuthorizationCodeGrant extends Context.Service<AuthorizationCodeGrant, Feature>()(
  "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant",
) {
  static readonly layer = Features.layer(
    AuthorizationCodeGrant,
    Effect.gen(function* () {
      const grants = yield* Grants
      const issuer = yield* TokenIssuer

      const exchange: GrantType = Effect.fn("AuthorizationCodeGrant.exchange")(
        function* ({ client, parameters, presented }) {
          const request = yield* decodeRequest(parameters)
          const code = yield* Effect.mapError(decodeCode(request.code), () => invalidGrant)
          const current = yield* grants.coded(code)
          if (current.client !== client.id) return yield* invalidGrant

          const { scopes } = current
          const plan = yield* issuer.plan({ client, grant: current, scopes, presented })
          const grant = yield* grants.redeem({
            code,
            client: client.id,
            redirectUri: request.redirect_uri,
            verifier: Option.fromUndefinedOr(request.code_verifier),
          })

          return yield* issuer.issue({ client, grant, plan })
        },
        Effect.catchTag(["GrantRefused", "AccountGone"], () => Effect.fail(invalidGrant)),
        orServerError,
      )

      return [GrantTypes.entry("authorization_code", exchange, 0)]
    }),
  )
}
