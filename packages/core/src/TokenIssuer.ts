import { Context, Duration, Effect, Layer, Schema } from "effect"
import type { Client } from "./Client.ts"
import type { Grant } from "./Grant.ts"
import { Grants, type GrantsUnavailable } from "./Grants.ts"
import { IdTokens, type AccountGone, type IdTokenUnavailable } from "./IdTokens.ts"
import { AccessToken, RefreshToken, Scope } from "./Ids.ts"
import { ProviderConfig } from "./ProviderConfig.ts"
import { spaceDelimited } from "./SpaceDelimited.ts"

export const TokenResponse = Schema.Struct({
  access_token: AccessToken,
  token_type: Schema.Literal("Bearer"),
  expires_in: Schema.Int,
  scope: spaceDelimited(Scope),
  id_token: Schema.optionalKey(Schema.String),
  refresh_token: Schema.optionalKey(RefreshToken),
})
export type TokenResponse = typeof TokenResponse.Type

const includes = (scopes: ReadonlyArray<Scope>, name: string): boolean =>
  scopes.some((scope) => scope === name)

export class TokenIssuer extends Context.Service<
  TokenIssuer,
  {
    readonly issue: (options: {
      readonly client: Client
      readonly grant: Grant
      readonly scopes: ReadonlyArray<Scope>
    }) => Effect.Effect<TokenResponse, AccountGone | GrantsUnavailable | IdTokenUnavailable>
  }
>()("@effect-oidc/core/TokenIssuer") {
  static readonly layer = Layer.effect(
    TokenIssuer,
    Effect.gen(function* () {
      const { lifetimes } = yield* ProviderConfig
      const grants = yield* Grants
      const idTokens = yield* IdTokens

      const issue = Effect.fn("TokenIssuer.issue")(function* (options: {
        readonly client: Client
        readonly grant: Grant
        readonly scopes: ReadonlyArray<Scope>
      }) {
        const { client, grant, scopes } = options
        const accessToken = yield* grants.issueAccessToken(grant, scopes)
        const response: TokenResponse = {
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: Duration.toSeconds(lifetimes.accessToken),
          scope: scopes,
        }
        const identified = includes(scopes, "openid")
          ? { ...response, id_token: yield* idTokens.sign({ client, grant, accessToken }) }
          : response
        if (!includes(grant.scopes, "offline_access")) return identified

        return { ...identified, refresh_token: yield* grants.issueRefreshToken(grant) }
      })

      return TokenIssuer.of({ issue })
    }),
  )
}
