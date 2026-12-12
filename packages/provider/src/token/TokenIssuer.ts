import { Array, Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import * as Features from "../feature/Features.ts"
import { AccessTokenFormats } from "./AccessTokenFormats.ts"
import type { ClaimSet } from "../account/Claims.ts"
import { isPublicClient, type Client } from "../client/Client.ts"
import { isBoundAsAsked } from "../internal/ClientDemands.ts"
import { tokenLifetimes } from "../internal/ClientLifetimes.ts"
import { Confirmations } from "./Confirmations.ts"
import { Scheme } from "../endpoint/Endpoint.ts"
import { endsBy, type Grant } from "../grant/Grant.ts"
import { Grants, type GrantsUnavailable } from "../grant/Grants.ts"
import { IdTokens, type AccountGone, type IdTokenUnavailable } from "./IdTokens.ts"
import { AccessToken, RefreshToken, Scope } from "../identifier/Ids.ts"
import { InvalidGrant, ServerError } from "../endpoint/OAuthError.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { spaceDelimited } from "../internal/SpaceDelimited.ts"
import {
  TokenRules,
  claimsOf,
  contentWith,
  keepsBinding,
  type AccessContent,
  type TokenRequest,
  type TokenRuleError,
} from "./TokenRules.ts"

export const TokenResponse = Schema.StructWithRest(
  Schema.Struct({
    access_token: AccessToken,
    token_type: Scheme,
    expires_in: Schema.Int,
    scope: spaceDelimited(Scope),
    id_token: Schema.optionalKey(Schema.String),
    refresh_token: Schema.optionalKey(RefreshToken),
  }),
  [Schema.Record(Schema.String, Schema.Json)],
)
export type TokenResponse = typeof TokenResponse.Type

export type TokenPlan = {
  readonly scopes: ReadonlyArray<Scope>
  readonly scheme: Scheme
  readonly access: AccessContent
}

type Expiring = {
  readonly client: Client
  readonly grant: Grant
  readonly until?: DateTime.Utc
}

type Issue = Expiring & {
  readonly plan: TokenPlan
  readonly refreshToken?: "Kept" | "New"
  readonly pushedWith?: ClaimSet
}

const includes = (scopes: ReadonlyArray<Scope>, name: string): boolean =>
  scopes.some((scope) => scope === name)

const pushedClaims = ({ pushedWith }: Issue, refreshToken: RefreshToken | undefined) => {
  if (pushedWith === undefined) return {}

  return { claims: pushedWith, ...(refreshToken === undefined ? {} : { refreshToken }) }
}

const boundElsewhere = new InvalidGrant({ description: "the grant is bound to another key" })

const unbindable = new ServerError({
  description: "the client wants bound tokens, which this provider cannot give",
})

export class TokenIssuer extends Context.Service<
  TokenIssuer,
  {
    readonly plan: (request: TokenRequest) => Effect.Effect<TokenPlan, TokenRuleError>
    readonly expiresIn: (options: Expiring) => Effect.Effect<number>
    readonly issueAccess: (
      options: Issue,
    ) => Effect.Effect<AccessToken, GrantsUnavailable | ServerError>
    readonly issue: (
      options: Issue,
    ) => Effect.Effect<
      TokenResponse,
      AccountGone | GrantsUnavailable | IdTokenUnavailable | ServerError
    >
  }
>()("@effect-oidc/provider/token/TokenIssuer") {
  static readonly layer = Layer.effect(
    TokenIssuer,
    Effect.gen(function* () {
      const { lifetimes } = yield* ProviderConfig
      const confirmations = yield* Confirmations
      const formats = yield* Features.view(AccessTokenFormats)
      const grants = yield* Grants
      const idTokens = yield* IdTokens
      const rules = yield* Features.view(TokenRules)

      const plan = Effect.fn("TokenIssuer.plan")(function* (request: TokenRequest) {
        const { bound = {}, scopes } = request
        const all = yield* rules.all
        const changes = yield* Effect.forEach(all, (rule) => rule(request))
        const unchanged: AccessContent = { scopes, claims: {}, response: {}, bound: {} }
        const access = Array.reduce(changes, unchanged, contentWith)
        if (!keepsBinding(bound, access.bound)) return yield* boundElsewhere
        if (!isBoundAsAsked(request.client, access.bound)) return yield* unbindable

        return { scopes, scheme: yield* confirmations.schemeOf(access.bound), access }
      })

      const latestFor = ({ client, grant, until }: Expiring, from: DateTime.Utc): DateTime.Utc => {
        const own = DateTime.addDuration(from, tokenLifetimes(client, lifetimes).accessToken)
        const within = endsBy(grant, own)

        return until === undefined ? within : DateTime.min(within, until)
      }

      const expiresIn = Effect.fnUntraced(function* (options: Expiring) {
        const now = yield* DateTime.now
        const left = DateTime.distance(now, latestFor(options, now))

        return Math.floor(Duration.toSeconds(left))
      })

      const formatted = Effect.fnUntraced(function* (
        { client, grant, plan: { access } }: Issue,
        times: { readonly issuedAt: DateTime.Utc; readonly expiresAt: DateTime.Utc },
      ) {
        const all = yield* formats.all
        const made = yield* Effect.forEach(all, (format) =>
          format({ client, grant, scopes: access.scopes, claims: claimsOf(access), ...times }),
        )

        return Option.firstSomeOf(made)
      })

      const issueAccess = Effect.fn("TokenIssuer.issueAccess")(function* (options: Issue) {
        const { client, grant, plan: planned } = options
        const issuedAt = yield* DateTime.now
        const expiresAt = latestFor(options, issuedAt)
        const lifetime = DateTime.distance(issuedAt, expiresAt)
        const token = yield* formatted(options, { issuedAt, expiresAt })

        return yield* grants.issueAccessToken(grant, planned.access.scopes, {
          claims: claimsOf(planned.access),
          lifetime,
          token,
          ...(client.id === grant.client ? {} : { holder: client.id }),
        })
      })

      const refreshFor = Effect.fnUntraced(function* (options: Issue) {
        const { client, grant, plan: planned } = options
        const isKept = options.refreshToken === "Kept"
        if (isKept || !includes(grant.scopes, "offline_access")) return {}

        const token = yield* grants.issueRefreshToken(grant, {
          lifetime: tokenLifetimes(client, lifetimes).refreshToken,
          bound: isPublicClient(client.authentication) ? planned.access.bound : {},
        })

        return { refresh_token: token }
      })

      const issue = Effect.fn("TokenIssuer.issue")(function* (options: Issue) {
        const { client, grant, plan: planned } = options
        const expires_in = yield* expiresIn(options)
        const accessToken = yield* issueAccess(options)
        const response: TokenResponse = {
          ...planned.access.response,
          access_token: accessToken,
          token_type: planned.scheme,
          expires_in,
          scope: planned.access.scopes,
        }
        const refreshed = yield* refreshFor(options)
        if (!includes(planned.scopes, "openid")) return { ...response, ...refreshed }

        const idToken = yield* idTokens.sign({
          client,
          grant,
          accessToken,
          ...pushedClaims(options, refreshed.refresh_token),
        })

        return { ...response, ...refreshed, id_token: idToken }
      })

      return TokenIssuer.of({ plan, expiresIn, issueAccess, issue })
    }),
  )
}
