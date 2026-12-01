import { Context, Effect, Layer, Option, Schema } from "effect"
import type { Client } from "../client/Client.ts"
import { allowsGrant } from "../client/Client.ts"
import { ClientAuthentication, type Presented } from "../client/ClientAuthentication.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import {
  InvalidRequest,
  UnauthorizedClient,
  UnsupportedGrantType,
  orServerError,
  type AccessDenied,
  type AuthorizationPending,
  type ExpiredToken,
  type InvalidClient,
  type InvalidDpopProof,
  type InvalidGrant,
  type ServerError,
  type SlowDown,
} from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import * as Registry from "../registry/Registry.ts"
import { TokenResponse } from "./TokenIssuer.ts"
import type { TokenRuleError } from "./TokenRules.ts"

export type GrantTypeError =
  | AccessDenied
  | AuthorizationPending
  | ExpiredToken
  | InvalidGrant
  | SlowDown
  | TokenRuleError
  | UnauthorizedClient

export type GrantType = (request: {
  readonly client: Client
  readonly parameters: Parameters.Parameters
  readonly presented: Presented
}) => Effect.Effect<TokenResponse, GrantTypeError>

export class GrantTypes extends Context.Service<GrantTypes, Registry.Registry<GrantType>>()(
  "@effect-oidc/provider/token/GrantTypes",
) {
  static readonly layer = Layer.effect(GrantTypes, Registry.make<GrantType>("GrantTypes"))
}

export type TokenCheck = (request: {
  readonly client: Client
  readonly presented: Presented
}) => Effect.Effect<void, InvalidDpopProof | InvalidRequest | ServerError>

export class TokenChecks extends Context.Service<TokenChecks, Registry.Registry<TokenCheck>>()(
  "@effect-oidc/provider/token/TokenChecks",
) {
  static readonly layer = Layer.effect(TokenChecks, Registry.make<TokenCheck>("TokenChecks"))
}

export type TokenError = GrantTypeError | InvalidClient | UnsupportedGrantType

export const PATH = "/token"

const encode = Schema.encodeEffect(Schema.toCodecJson(TokenResponse))

export const presentedBy = Effect.fnUntraced(function* (call: Endpoint.Call) {
  const presented: Presented = {
    authorization: Option.fromUndefinedOr(call.authorization),
    parameters: yield* Parameters.fromPairs(call.parameters),
    proofs: call.proofs,
  }

  return presented
})

export class TokenEndpoint extends Context.Service<
  TokenEndpoint,
  {
    readonly token: (presented: Presented) => Effect.Effect<TokenResponse, TokenError>
  }
>()("@effect-oidc/provider/token/TokenEndpoint") {
  static readonly layer = Layer.effect(
    TokenEndpoint,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const authentication = yield* ClientAuthentication
      const checks = yield* TokenChecks
      const grantTypes = yield* GrantTypes

      const token = Effect.fn("TokenEndpoint.token")(function* (presented: Presented) {
        const client = yield* authentication.authenticate(presented)
        const name = presented.parameters["grant_type"]
        if (name === undefined)
          return yield* new InvalidRequest({ description: "grant_type is required" })

        const grantType = yield* grantTypes.find(name)
        if (Option.isNone(grantType))
          return yield* new UnsupportedGrantType({ description: "grant_type is not supported" })
        if (!allowsGrant(client, name))
          return yield* new UnauthorizedClient({ description: `the client may not use ${name}` })

        const all = yield* checks.all
        yield* Effect.forEach(all, (check) => check({ client, presented }), { discard: true })

        return yield* grantType.value({ client, parameters: presented.parameters, presented })
      })

      yield* Endpoint.install(
        {
          name: "token",
          path: PATH,
          methods: ["POST"],
          crossOrigin: true,
          handle: (call) =>
            presentedBy(call).pipe(
              Effect.flatMap(token),
              Effect.flatMap(encode),
              Effect.map(Endpoint.document),
              orServerError,
              Effect.catch((error) => Effect.succeed(Endpoint.failed("Basic")(error))),
            ),
        },
        Effect.gen(function* () {
          return {
            token_endpoint: `${issuer}${PATH}`,
            grant_types_supported: yield* grantTypes.names,
            token_endpoint_auth_methods_supported: [
              ...(yield* authentication.methods.names),
              "none",
            ],
          }
        }),
      )

      return TokenEndpoint.of({ token })
    }),
  )
}
