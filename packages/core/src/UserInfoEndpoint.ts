import { Array, Context, Effect, Layer, Option, Schema } from "effect"
import { AccountProvider, releasedClaims } from "./AccountProvider.ts"
import { type ClaimSet, pick, requestedClaims } from "./Claims.ts"
import type { Client } from "./Client.ts"
import { ClientRegistry } from "./ClientRegistry.ts"
import * as Endpoint from "./Endpoint.ts"
import { Grants } from "./Grants.ts"
import { AccessToken } from "./Ids.ts"
import { KeyStore } from "./KeyStore.ts"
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
import { TokenSigner } from "./TokenSigner.ts"

export type UserInfoError =
  | InsufficientScope
  | InvalidRequest
  | InvalidToken
  | MissingToken
  | ServerError

export type UserInfo =
  | { readonly _tag: "Plain"; readonly claims: ClaimSet }
  | { readonly _tag: "Signed"; readonly token: string }

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ userinfo_signed_response_alg: Schema.String }),
)

const PATH = "/userinfo"

const BEARER = /^bearer ([A-Za-z0-9\-._~+/]+=*)$/i

const decodeToken = Schema.decodeEffect(AccessToken)

const invalidToken = new InvalidToken({ description: "the access token is not valid" })

export const bearerToken = Effect.fnUntraced(function* (call: Endpoint.Call) {
  const parameters = yield* Parameters.fromPairs(call.parameters)
  const header = BEARER.exec(call.authorization ?? "")?.[1]
  const body = call.method === "POST" ? parameters["access_token"] : undefined
  if (header !== undefined && body !== undefined)
    return yield* new InvalidRequest({ description: "more than one access token" })

  const presented = header ?? body
  if (presented === undefined)
    return yield* new MissingToken({ description: "an access token is required" })

  return yield* Effect.mapError(decodeToken(presented), () => invalidToken)
})

const isForUs = (audience: Schema.Json | undefined, issuer: string): boolean =>
  audience === undefined || Array.ensure(audience).includes(issuer)

const answerFor = (info: UserInfo): Endpoint.Answer =>
  info._tag === "Plain"
    ? Endpoint.document(info.claims)
    : Endpoint.answer({ _tag: "Signed", token: info.token })

export class UserInfoEndpoint extends Context.Service<
  UserInfoEndpoint,
  {
    readonly userInfo: (
      token: AccessToken,
    ) => Effect.Effect<UserInfo, InsufficientScope | InvalidToken | ServerError>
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
      const keys = yield* KeyStore
      const signer = yield* TokenSigner

      const rendered = Effect.fnUntraced(function* (client: Client, claims: ClaimSet) {
        const settings = decodeSettings(client.metadata)
        if (Option.isNone(settings)) return { _tag: "Plain" as const, claims }

        const token = yield* signer.sign({
          algorithm: settings.value.userinfo_signed_response_alg,
          type: "JWT",
          claims: { ...claims, iss: config.issuer, aud: client.id },
        })

        return { _tag: "Signed" as const, token }
      })

      const userInfo = Effect.fn("UserInfoEndpoint.userInfo")(
        function* (token: AccessToken) {
          const { access, grant } = yield* grants.access(token)
          if (!isForUs(access.claims["aud"], config.issuer)) return yield* invalidToken
          if (!access.scopes.some((scope) => scope === "openid"))
            return yield* new InsufficientScope({ description: "the openid scope is required" })

          const { signIn } = grant
          if (signIn === undefined) return yield* invalidToken

          const account = yield* accounts.find(signIn.account)
          const client = yield* clients.find(grant.client)
          if (Option.isNone(account) || Option.isNone(client)) return yield* invalidToken

          const names = [
            ...releasedClaims(account.value, access.scopes, config.scopes),
            ...requestedClaims(grant.claims, "userinfo"),
          ]

          const claims = {
            ...pick(account.value.claims, names),
            sub: yield* subjects.of(client.value, signIn.account),
          }

          return yield* rendered(client.value, claims)
        },
        Effect.catchTag("GrantRefused", () => Effect.fail(invalidToken)),
        orServerError,
      )

      yield* Endpoint.install(
        {
          name: "userinfo",
          path: PATH,
          methods: ["GET", "POST"],
          crossOrigin: true,
          handle: (call) =>
            bearerToken(call).pipe(
              Effect.flatMap(userInfo),
              Effect.map(answerFor),
              Effect.catch((error) => Effect.succeed(Endpoint.failed("Bearer")(error))),
            ),
        },
        Effect.map(keys.algorithms, (algorithms) => ({
          userinfo_endpoint: `${config.issuer}${PATH}`,
          userinfo_signing_alg_values_supported: [...algorithms],
        })),
      )

      return UserInfoEndpoint.of({ userInfo })
    }),
  )
}
