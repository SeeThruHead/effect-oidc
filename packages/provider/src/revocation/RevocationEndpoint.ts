import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { Grants } from "../grant/Grants.ts"
import { AccessToken, RefreshToken, type ClientId } from "../identifier/Ids.ts"
import { orServerError } from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { presentedBy } from "../token/TokenEndpoint.ts"
import { Context, Effect, Schema } from "effect"

const PATH = "/revoke"

const decodeRequest = Parameters.decode(Schema.Struct({ token: Schema.String }))

const decodeAccess = Schema.decodeEffect(AccessToken)

const decodeRefresh = Schema.decodeEffect(RefreshToken)

const unknownTags = ["GrantRefused", "SchemaError"] as const

export class RevocationEndpoint extends Context.Service<RevocationEndpoint, Feature>()(
  "@effect-oidc/provider/revocation/RevocationEndpoint",
) {
  static readonly layer = Features.layer(
    RevocationEndpoint,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const authentication = yield* ClientAuthentication
      const grants = yield* Grants

      const revokeAccess = Effect.fnUntraced(
        function* (text: string, client: ClientId) {
          const token = yield* decodeAccess(text)
          const { holder } = yield* grants.access(token)
          if (holder === client) yield* grants.forgetAccessToken(token)
        },
        Effect.catchTag(unknownTags, () => Effect.void),
      )

      const revokeRefresh = Effect.fnUntraced(
        function* (text: string, client: ClientId) {
          const token = yield* decodeRefresh(text)
          const grant = yield* grants.granted(token)
          if (grant.client === client) yield* grants.revoke(grant.id)
        },
        Effect.catchTag(unknownTags, () => Effect.void),
      )

      const revoke = Effect.fn("RevocationEndpoint.revoke")(function* (call: Endpoint.Call) {
        const presented = yield* presentedBy(call)
        const client = yield* authentication.authenticate(presented)
        const { token } = yield* decodeRequest(presented.parameters)

        yield* Effect.all([revokeAccess(token, client.id), revokeRefresh(token, client.id)])

        return Endpoint.answer(Endpoint.Reply.cases.Empty.make({}))
      }, orServerError)

      return [
        ...Endpoint.features(
          {
            name: "revocation",
            path: PATH,
            methods: ["POST"],
            crossOrigin: true,
            handle: (call) =>
              Effect.catch(revoke(call), (error) =>
                Effect.succeed(Endpoint.failed("Basic")(error)),
              ),
          },
          Effect.map(authentication.methods, (names) => ({
            revocation_endpoint: `${issuer}${PATH}`,
            revocation_endpoint_auth_methods_supported: [...names, "none"],
          })),
        ),
      ]
    }),
  )
}
