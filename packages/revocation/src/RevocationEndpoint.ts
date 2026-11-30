import { ClientAuthentication } from "@effect-oidc/core/ClientAuthentication"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { Grants } from "@effect-oidc/core/Grants"
import { AccessToken, RefreshToken, type ClientId } from "@effect-oidc/core/Ids"
import { orServerError } from "@effect-oidc/core/OAuthError"
import * as Parameters from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { presentedBy } from "@effect-oidc/core/TokenEndpoint"
import { Effect, Layer, Schema } from "effect"

const PATH = "/revoke"

const decodeRequest = Parameters.decode(Schema.Struct({ token: Schema.String }))

const decodeAccess = Schema.decodeEffect(AccessToken)

const decodeRefresh = Schema.decodeEffect(RefreshToken)

const unknownTags = ["GrantRefused", "SchemaError"] as const

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { issuer } = yield* ProviderConfig
    const authentication = yield* ClientAuthentication
    const grants = yield* Grants

    const revokeAccess = Effect.fnUntraced(
      function* (text: string, client: ClientId) {
        const token = yield* decodeAccess(text)
        const { grant } = yield* grants.access(token)
        if (grant.client === client) yield* grants.forgetAccessToken(token)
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

      return Endpoint.answer({ _tag: "Empty" })
    }, orServerError)

    yield* Endpoint.install(
      {
        name: "revocation",
        path: PATH,
        methods: ["POST"],
        crossOrigin: true,
        handle: (call) =>
          Effect.catch(revoke(call), (error) => Effect.succeed(Endpoint.failed("Basic")(error))),
      },
      Effect.map(authentication.methods.names, (names) => ({
        revocation_endpoint: `${issuer}${PATH}`,
        revocation_endpoint_auth_methods_supported: [...names, "none"],
      })),
    )
  }),
)
