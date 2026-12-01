import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import type { Client } from "../client/Client.ts"
import type { Presented } from "../client/ClientAuthentication.ts"
import { tokenLifetimes } from "../internal/ClientLifetimes.ts"
import { Grants } from "../grant/Grants.ts"
import { IdTokens } from "../token/IdTokens.ts"
import type { AccessToken } from "../identifier/Ids.ts"
import { UnauthorizedClient } from "../endpoint/OAuthError.ts"
import { Parameters } from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import type { Fields } from "../authorization/ResponseMode.ts"
import { ResponseTypes, type Granted, type ResponseType } from "../authorization/ResponseType.ts"
import { GrantTypes } from "../token/TokenEndpoint.ts"
import { TokenIssuer, type TokenPlan } from "../token/TokenIssuer.ts"
import { Context, Duration, Effect, Option } from "effect"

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

export class Implicit extends Context.Service<Implicit, Feature>()(
  "@effect-oidc/provider/implicit/Implicit",
) {
  static readonly layer = (flows: ReadonlyArray<ReadonlyArray<Part>>) =>
    Features.layer(
      Implicit,
      Effect.gen(function* () {
        const { lifetimes } = yield* ProviderConfig
        const grants = yield* Grants
        const idTokens = yield* IdTokens
        const tokens = yield* TokenIssuer

        const tokenFields = (
          accessToken: AccessToken,
          client: Client,
          plan: TokenPlan,
        ): Fields => ({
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

        return [
          ...flows.map((parts, index) =>
            ResponseTypes.entry(parts.join(" "), typeOf(parts), index + 1),
          ),
          GrantTypes.entry(
            "implicit",
            () => new UnauthorizedClient({ description: "implicit is not a token request" }),
          ),
        ]
      }),
    )
}
