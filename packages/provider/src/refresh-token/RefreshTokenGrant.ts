import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { isConfidentialClient, type Client } from "../client/Client.ts"
import { Grants } from "../grant/Grants.ts"
import { RefreshToken, type Scope } from "../identifier/Ids.ts"
import { InvalidGrant, InvalidScope, orServerError } from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { GrantTypes, type GrantType } from "../token/TokenEndpoint.ts"
import { TokenIssuer } from "../token/TokenIssuer.ts"
import { Context, Effect, Option, Schema } from "effect"

const decodeRequest = Parameters.decode(
  Schema.Struct({ refresh_token: Schema.String, scope: Schema.optionalKey(Schema.String) }),
)

const decodeToken = Schema.decodeEffect(RefreshToken)

const invalidGrant = new InvalidGrant({ description: "the refresh token is not valid" })

const decodeRotation = Schema.decodeUnknownOption(
  Schema.Struct({ refresh_token_rotation: Schema.Literal(false) }),
)

const keepsItsToken = (client: Client): boolean =>
  isConfidentialClient(client.authentication) && Option.isSome(decodeRotation(client.metadata))

const narrowed = Effect.fnUntraced(function* (
  granted: ReadonlyArray<Scope>,
  asked: string | undefined,
) {
  if (asked === undefined) return granted

  const names = asked.split(" ").filter((name) => name !== "")
  if (!names.every((name) => granted.some((scope) => scope === name)))
    return yield* new InvalidScope({ description: "the scope was not granted" })

  return granted.filter((scope) => names.includes(scope))
})

export class RefreshTokenGrant extends Context.Service<RefreshTokenGrant, Feature>()(
  "@effect-oidc/provider/refresh-token/RefreshTokenGrant",
) {
  static readonly layer = Features.layer(
    RefreshTokenGrant,
    Effect.gen(function* () {
      const grants = yield* Grants
      const issuer = yield* TokenIssuer

      const exchange: GrantType = Effect.fn("RefreshTokenGrant.exchange")(
        function* ({ client, parameters, presented }) {
          const request = yield* decodeRequest(parameters)
          const token = yield* Effect.mapError(
            decodeToken(request.refresh_token),
            () => invalidGrant,
          )
          const current = yield* grants.granted(token)
          if (current.client !== client.id) return yield* invalidGrant

          const scopes = yield* narrowed(current.scopes, request.scope)
          const bound = yield* grants.boundTo(token)
          const plan = yield* issuer.plan({ client, grant: current, scopes, presented, bound })
          if (keepsItsToken(client)) {
            const { grant } = yield* grants.refresh(token)

            return yield* issuer.issue({ client, grant, plan, refreshToken: "Kept" })
          }

          const grant = yield* grants.rotate({ token, client: client.id })

          return yield* issuer.issue({ client, grant, plan })
        },
        Effect.catchTag(["GrantRefused", "AccountGone"], () => Effect.fail(invalidGrant)),
        orServerError,
      )

      return [GrantTypes.entry("refresh_token", exchange, 1)]
    }),
  )
}
