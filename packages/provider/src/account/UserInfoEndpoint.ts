import * as Features from "../feature/Features.ts"
import { Array, Context, Data, Effect, Layer, Option, Schema } from "effect"
import { AccountProvider, releasedClaims } from "./AccountProvider.ts"
import { type ClaimSet, pick, requestedClaims } from "./Claims.ts"
import type { Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { Confirmations, type ConfirmationError, type Use } from "../token/Confirmations.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { Grants } from "../grant/Grants.ts"
import { AccessToken } from "../identifier/Ids.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import {
  InsufficientScope,
  InvalidToken,
  MissingToken,
  orServerError,
  InvalidRequest,
} from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Subjects } from "./Subjects.ts"
import { TokenSigner } from "../token/TokenSigner.ts"

export type UserInfoError =
  | ConfirmationError
  | InsufficientScope
  | InvalidRequest
  | InvalidToken
  | MissingToken

export type UserInfo = Data.TaggedEnum<{
  Plain: { readonly claims: ClaimSet }
  Signed: { readonly token: string }
}>

export const UserInfo = Data.taggedEnum<UserInfo>()

type Presented = { readonly scheme: Endpoint.Scheme; readonly token: AccessToken }

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ userinfo_signed_response_alg: Schema.String }),
)

const PATH = "/userinfo"

const IN_HEADER = /^(bearer|dpop) ([A-Za-z0-9\-._~+/]+=*)$/i

const decodeToken = Schema.decodeEffect(AccessToken)

const invalidToken = new InvalidToken({ description: "the access token is not valid" })

const schemeNamed = (name: string | undefined): Endpoint.Scheme =>
  name?.toLowerCase() === "dpop" ? "DPoP" : "Bearer"

const schemeIn = ({ authorization = "" }: Endpoint.Call): Endpoint.Scheme =>
  schemeNamed(authorization.split(" ")[0])

export const presentedToken = Effect.fnUntraced(function* (call: Endpoint.Call) {
  const parameters = yield* Parameters.fromPairs(call.parameters)
  const header = IN_HEADER.exec(call.authorization ?? "")?.[2]
  const body = call.method === "POST" ? parameters["access_token"] : undefined
  if (header !== undefined && body !== undefined)
    return yield* new InvalidRequest({ description: "more than one access token" })

  const text = header ?? body
  if (text === undefined)
    return yield* new MissingToken({ description: "an access token is required" })

  const token = yield* Effect.mapError(decodeToken(text), () => invalidToken)
  const presented: Presented = { scheme: schemeIn(call), token }

  return presented
})

const isForUs = (audience: Schema.Json | undefined, issuer: string): boolean =>
  audience === undefined || Array.ensure(audience).includes(issuer)

const answerFor = UserInfo.$match({
  Plain: ({ claims }) => Endpoint.document(claims),
  Signed: ({ token }) => Endpoint.answer(Endpoint.Reply.cases.Signed.make({ token })),
})

export class UserInfoEndpoint extends Context.Service<
  UserInfoEndpoint,
  {
    readonly userInfo: (
      use: Use,
    ) => Effect.Effect<UserInfo, ConfirmationError | InsufficientScope | InvalidToken>
  }
>()("@effect-oidc/provider/account/UserInfoEndpoint") {
  static readonly layer = Layer.effect(
    UserInfoEndpoint,
    Effect.gen(function* () {
      const config = yield* ProviderConfig
      const confirmations = yield* Confirmations
      const grants = yield* Grants
      const accounts = yield* AccountProvider
      const clients = yield* ClientRegistry
      const subjects = yield* Subjects
      const keys = yield* KeyStore
      const signer = yield* TokenSigner
      const url = `${config.issuer}${PATH}`

      const rendered = Effect.fnUntraced(function* (client: Client, claims: ClaimSet) {
        const settings = decodeSettings(client.metadata)
        if (Option.isNone(settings)) return UserInfo.Plain({ claims })

        const token = yield* signer.sign({
          algorithm: settings.value.userinfo_signed_response_alg,
          type: "JWT",
          claims: { ...claims, iss: config.issuer, aud: client.id },
        })

        return UserInfo.Signed({ token })
      })

      const userInfo = Effect.fn("UserInfoEndpoint.userInfo")(
        function* (use: Use) {
          const { access, grant, holder } = yield* grants.access(use.token)
          const isAllowed = yield* confirmations.allow(access.claims, use)
          if (!isAllowed || !isForUs(access.claims["aud"], config.issuer))
            return yield* invalidToken
          if (!access.scopes.some((scope) => scope === "openid"))
            return yield* new InsufficientScope({ description: "the openid scope is required" })

          const { signIn } = grant
          if (signIn === undefined) return yield* invalidToken

          const account = yield* accounts.find(signIn.account)
          const client = yield* clients.find(holder)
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

      yield* Features.add(
        Endpoint.features(
          {
            name: "userinfo",
            path: PATH,
            methods: ["GET", "POST"],
            crossOrigin: true,
            handle: (call) =>
              presentedToken(call).pipe(
                Effect.flatMap((presented) => userInfo({ ...presented, call, url })),
                Effect.map(answerFor),
                Effect.catch((error) => Effect.succeed(Endpoint.failed(schemeIn(call))(error))),
              ),
          },
          Effect.map(keys.algorithms, (algorithms) => ({
            userinfo_endpoint: url,
            userinfo_signing_alg_values_supported: [...algorithms],
          })),
        ),
      )

      return UserInfoEndpoint.of({ userInfo })
    }),
  )
}
