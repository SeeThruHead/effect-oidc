import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { isPublicClient, type Client } from "../client/Client.ts"
import { Grants } from "../grant/Grants.ts"
import { InvalidScope, UnauthorizedClient, orServerError } from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import type { ScopeClaims } from "../configuration/ProviderConfig.ts"
import { RequestExtensions } from "../authorization/RequestExtensions.ts"
import { Scopes } from "../account/Scopes.ts"
import { words } from "../internal/SpaceDelimited.ts"
import { GrantTypes, type GrantType } from "../token/TokenEndpoint.ts"
import { TokenIssuer } from "../token/TokenIssuer.ts"
import { Context, Effect, Schema } from "effect"

const decodeRequest = Parameters.decode(Schema.Struct({ scope: Schema.optionalKey(Schema.String) }))

const hasNoPerson = (scope: string, known: ScopeClaims): boolean =>
  scope !== "offline_access" && known[scope]?.length === 0

const scopesFor = Effect.fnUntraced(function* (
  client: Client,
  asked: string | undefined,
  known: ScopeClaims,
) {
  const own = client.scopes.filter((scope) => hasNoPerson(scope, known))
  const names = asked === undefined ? own : words(asked)
  if (names.length === 0)
    return yield* new InvalidScope({ description: "the client has no scope of its own" })
  if (!names.every((name) => own.some((scope) => scope === name)))
    return yield* new InvalidScope({ description: "the client may not have this scope itself" })

  return own.filter((scope) => names.some((name) => name === scope))
})

export class ClientCredentialsGrant extends Context.Service<ClientCredentialsGrant, Feature>()(
  "@effect-oidc/provider/client-credentials/ClientCredentialsGrant",
) {
  static readonly layer = Features.layer(
    ClientCredentialsGrant,
    Effect.gen(function* () {
      const knownScopes = yield* Scopes
      const requestExtensions = yield* RequestExtensions
      const grants = yield* Grants
      const issuer = yield* TokenIssuer

      const exchange: GrantType = Effect.fn("ClientCredentialsGrant.exchange")(function* ({
        client,
        parameters,
        presented,
      }) {
        if (isPublicClient(client.authentication))
          return yield* new UnauthorizedClient({ description: "the client must prove who it is" })

        const request = yield* decodeRequest(parameters)
        const known = yield* knownScopes.known
        const scopes = yield* scopesFor(client, request.scope, known)
        const extensions = yield* requestExtensions.read({ client, parameters, scopes })
        const grant = yield* grants.open({ client: client.id, scopes, extensions })
        const plan = yield* issuer.plan({ client, grant, scopes, presented })

        return yield* issuer.issue({ client, grant, plan })
      }, orServerError)

      return [GrantTypes.entry("client_credentials", exchange)]
    }),
  )
}
