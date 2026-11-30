import type { Client } from "@effect-oidc/core/Client"
import { Grants } from "@effect-oidc/core/Grants"
import { RefreshToken, type Scope } from "@effect-oidc/core/Ids"
import { InvalidGrant, InvalidScope, orServerError } from "@effect-oidc/core/OAuthError"
import * as Parameters from "@effect-oidc/core/Parameters"
import { GrantTypes, type GrantType } from "@effect-oidc/core/TokenEndpoint"
import { TokenIssuer } from "@effect-oidc/core/TokenIssuer"
import { Effect, Layer, Option, Schema } from "effect"

const decodeRequest = Parameters.decode(
  Schema.Struct({ refresh_token: Schema.String, scope: Schema.optionalKey(Schema.String) }),
)

const decodeToken = Schema.decodeEffect(RefreshToken)

const invalidGrant = new InvalidGrant({ description: "the refresh token is not valid" })

const decodeRotation = Schema.decodeUnknownOption(
  Schema.Struct({ refresh_token_rotation: Schema.Literal(false) }),
)

const keepsItsToken = (client: Client): boolean =>
  client.authentication._tag === "Confidential" && Option.isSome(decodeRotation(client.metadata))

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

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const grantTypes = yield* GrantTypes
    const grants = yield* Grants
    const issuer = yield* TokenIssuer

    const exchange: GrantType = Effect.fn("RefreshTokenGrant.exchange")(
      function* ({ client, parameters, presented }) {
        const request = yield* decodeRequest(parameters)
        const token = yield* Effect.mapError(decodeToken(request.refresh_token), () => invalidGrant)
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

    yield* grantTypes.add("refresh_token", exchange)
  }),
)
