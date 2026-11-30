import type { Client } from "@effect-oidc/core/Client"
import type { Presented } from "@effect-oidc/core/ClientAuthentication"
import { tokenLifetimes } from "@effect-oidc/core/ClientLifetimes"
import { Grants } from "@effect-oidc/core/Grants"
import { IdTokens } from "@effect-oidc/core/IdTokens"
import type { AccessToken } from "@effect-oidc/core/Ids"
import { UnauthorizedClient } from "@effect-oidc/core/OAuthError"
import { Parameters } from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import type { Fields } from "@effect-oidc/core/ResponseMode"
import { ResponseTypes, type Granted, type ResponseType } from "@effect-oidc/core/ResponseType"
import { GrantTypes } from "@effect-oidc/core/TokenEndpoint"
import { TokenIssuer, type TokenPlan } from "@effect-oidc/core/TokenIssuer"
import { Duration, Effect, Layer, Option } from "effect"

type Part = "code" | "id_token" | "token"

export const implicit: ReadonlyArray<ReadonlyArray<Part>> = [["id_token"], ["id_token", "token"]]

export const hybrid: ReadonlyArray<ReadonlyArray<Part>> = [
  ["code", "id_token"],
  ["code", "token"],
  ["code", "id_token", "token"],
]

const nothing: Presented = {
  authorization: Option.none(),
  parameters: Parameters.make({}),
  proofs: {},
}

const fieldsFrom = <A, B extends object>(onSome: (value: A) => B) => ({
  onNone: (): Partial<B> => ({}),
  onSome,
})

const when = <A, E>(wanted: boolean, effect: Effect.Effect<A, E>) =>
  wanted ? Effect.asSome(effect) : Effect.succeedNone

export const layer = (flows: ReadonlyArray<ReadonlyArray<Part>>) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const { lifetimes } = yield* ProviderConfig
      const types = yield* ResponseTypes
      const grantTypes = yield* GrantTypes
      const grants = yield* Grants
      const idTokens = yield* IdTokens
      const tokens = yield* TokenIssuer

      const tokenFields = (accessToken: AccessToken, client: Client, plan: TokenPlan): Fields => ({
        access_token: accessToken,
        token_type: plan.scheme,
        expires_in: String(Duration.toSeconds(tokenLifetimes(client, lifetimes).accessToken)),
        scope: plan.access.scopes.join(" "),
      })

      const respondWith = (parts: ReadonlyArray<Part>) =>
        Effect.fn("Implicit.respond")(function* (granted: Granted) {
          const { client, grant } = granted
          const plan = yield* tokens.plan({
            client,
            grant,
            scopes: grant.scopes,
            presented: nothing,
          })
          const code = yield* when(parts.includes("code"), grants.issueCode(grant))
          const accessToken = yield* when(
            parts.includes("token"),
            tokens.issueAccess({ client, grant, plan }),
          )
          const issued = {
            ...Option.match(
              code,
              fieldsFrom((each) => ({ code: each })),
            ),
            ...Option.match(
              accessToken,
              fieldsFrom((each) => ({ accessToken: each })),
            ),
          }
          const idToken = yield* when(
            parts.includes("id_token"),
            idTokens.sign({ client, grant, ...issued }),
          )
          const fields: Fields = {
            ...Option.match(
              code,
              fieldsFrom((each) => ({ code: each })),
            ),
            ...Option.match(
              accessToken,
              fieldsFrom((each) => tokenFields(each, client, plan)),
            ),
            ...Option.match(
              idToken,
              fieldsFrom((each) => ({ id_token: each })),
            ),
          }

          return fields
        })

      const typeOf = (parts: ReadonlyArray<Part>): ResponseType => ({
        defaultMode: "fragment",
        carriesTokens: true,
        needsNonce: parts.includes("id_token"),
        issuesCode: parts.includes("code"),
        respond: respondWith(parts),
      })

      yield* Effect.forEach(flows, (parts) => types.add(parts.join(" "), typeOf(parts)), {
        discard: true,
      })
      yield* grantTypes.add(
        "implicit",
        () => new UnauthorizedClient({ description: "implicit is not a token request" }),
      )
    }),
  )
