import { Grants } from "@effect-oidc/core/Grants"
import { AuthorizationCode, CodeVerifier } from "@effect-oidc/core/Ids"
import { InvalidGrant, orServerError } from "@effect-oidc/core/OAuthError"
import * as Parameters from "@effect-oidc/core/Parameters"
import { GrantTypes, type GrantType } from "@effect-oidc/core/TokenEndpoint"
import { TokenIssuer } from "@effect-oidc/core/TokenIssuer"
import { Effect, Layer, Option, Schema } from "effect"

const decodeRequest = Parameters.decode(
  Schema.Struct({
    code: Schema.String,
    redirect_uri: Schema.String,
    code_verifier: Schema.optionalKey(CodeVerifier),
  }),
)

const decodeCode = Schema.decodeEffect(AuthorizationCode)

const invalidGrant = new InvalidGrant({ description: "the authorization code is not valid" })

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const grantTypes = yield* GrantTypes
    const grants = yield* Grants
    const issuer = yield* TokenIssuer

    const exchange: GrantType = Effect.fn("AuthorizationCodeGrant.exchange")(
      function* ({ client, parameters }) {
        const request = yield* decodeRequest(parameters)
        const code = yield* Effect.mapError(decodeCode(request.code), () => invalidGrant)
        const grant = yield* grants.redeem({
          code,
          client: client.id,
          redirectUri: request.redirect_uri,
          verifier: Option.fromUndefinedOr(request.code_verifier),
        })

        return yield* issuer.issue({ client, grant, scopes: grant.scopes })
      },
      Effect.catchTag(["GrantRefused", "AccountGone"], () => Effect.fail(invalidGrant)),
      orServerError,
    )

    yield* grantTypes.add("authorization_code", exchange)
  }),
)
