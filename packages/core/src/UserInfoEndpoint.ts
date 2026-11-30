import { Context, Effect, Layer, Option, Schema } from "effect"
import { AccountProvider } from "./AccountProvider.ts"
import { type ClaimSet, pick, requestedClaims, scopeClaims } from "./Claims.ts"
import { ClientRegistry } from "./ClientRegistry.ts"
import * as Endpoint from "./Endpoint.ts"
import { Grants } from "./Grants.ts"
import { AccessToken } from "./Ids.ts"
import {
  InsufficientScope,
  InvalidToken,
  MissingToken,
  orServerError,
  InvalidRequest,
  type ServerError,
} from "./OAuthError.ts"
import * as Parameters from "./Parameters.ts"
import { ProviderConfig } from "./ProviderConfig.ts"
import { Subjects } from "./Subjects.ts"

export type UserInfoError =
  | InsufficientScope
  | InvalidRequest
  | InvalidToken
  | MissingToken
  | ServerError

const PATH = "/userinfo"

const BEARER = /^bearer ([A-Za-z0-9\-._~+/]+=*)$/i

const decodeToken = Schema.decodeEffect(AccessToken)

const invalidToken = new InvalidToken({ description: "the access token is not valid" })

export const bearerToken = Effect.fnUntraced(function* (call: Endpoint.Call) {
  const parameters = yield* Parameters.fromPairs(call.parameters)
  const header = BEARER.exec(call.authorization ?? "")?.[1]
  const body = call.carrier === "Body" ? parameters["access_token"] : undefined
  if (header !== undefined && body !== undefined)
    return yield* new InvalidRequest({ description: "more than one access token" })

  const presented = header ?? body
  if (presented === undefined)
    return yield* new MissingToken({ description: "an access token is required" })

  return yield* Effect.mapError(decodeToken(presented), () => invalidToken)
})

export class UserInfoEndpoint extends Context.Service<
  UserInfoEndpoint,
  {
    readonly userInfo: (
      token: AccessToken,
    ) => Effect.Effect<ClaimSet, InsufficientScope | InvalidToken | ServerError>
  }
>()("@effect-oidc/core/UserInfoEndpoint") {
  static readonly layer = Layer.effect(
    UserInfoEndpoint,
    Effect.gen(function* () {
      const config = yield* ProviderConfig
      const grants = yield* Grants
      const accounts = yield* AccountProvider
      const clients = yield* ClientRegistry
      const subjects = yield* Subjects

      const userInfo = Effect.fn("UserInfoEndpoint.userInfo")(
        function* (token: AccessToken) {
          const { access, grant } = yield* grants.access(token)
          if (!access.scopes.some((scope) => scope === "openid"))
            return yield* new InsufficientScope({ description: "the openid scope is required" })

          const account = yield* accounts.find(grant.signIn.account)
          const client = yield* clients.find(grant.client)
          if (Option.isNone(account) || Option.isNone(client)) return yield* invalidToken

          const names = [
            ...scopeClaims(access.scopes, config.scopes),
            ...requestedClaims(grant.claims, "userinfo"),
          ]

          return {
            ...pick(account.value.claims, names),
            sub: yield* subjects.of(client.value, grant.signIn.account),
          }
        },
        Effect.catchTag("GrantRefused", () => Effect.fail(invalidToken)),
        orServerError,
      )

      yield* Endpoint.install(
        {
          name: "userinfo",
          path: PATH,
          methods: ["GET", "POST"],
          handle: (call) =>
            bearerToken(call).pipe(
              Effect.flatMap(userInfo),
              Effect.map(Endpoint.document),
              Effect.catch((error) => Effect.succeed(Endpoint.failed("Bearer")(error))),
            ),
        },
        Effect.succeed({ userinfo_endpoint: `${config.issuer}${PATH}` }),
      )

      return UserInfoEndpoint.of({ userInfo })
    }),
  )
}
