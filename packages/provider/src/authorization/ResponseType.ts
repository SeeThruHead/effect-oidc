import { Context, Effect, Layer } from "effect"
import type { AuthorizationRequest } from "./AuthorizationRequest.ts"
import type { Client } from "../client/Client.ts"
import type { Grant } from "../grant/Grant.ts"
import { Grants, type GrantsUnavailable } from "../grant/Grants.ts"
import type { AccountGone, IdTokenUnavailable } from "../token/IdTokens.ts"
import * as Registry from "../registry/Registry.ts"
import type { Fields } from "./ResponseMode.ts"
import { words } from "../endpoint/SpaceDelimited.ts"
import type { TokenRuleError } from "../token/TokenRules.ts"

export type Granted = {
  readonly client: Client
  readonly grant: Grant
  readonly request: AuthorizationRequest
}

export type ResponseType = {
  readonly defaultMode: "query" | "fragment"
  readonly carriesTokens: boolean
  readonly needsNonce: boolean
  readonly issuesCode: boolean
  readonly respond: (
    granted: Granted,
  ) => Effect.Effect<Fields, AccountGone | GrantsUnavailable | IdTokenUnavailable | TokenRuleError>
}

export const normalized = (name: string): string => words(name).toSorted().join(" ")

export class ResponseTypes extends Context.Service<
  ResponseTypes,
  Registry.Registry<ResponseType>
>()("@effect-oidc/provider/authorization/ResponseTypes") {
  static readonly layer = Layer.effect(ResponseTypes, Registry.make<ResponseType>("ResponseTypes"))

  static readonly layerCode = Layer.effectDiscard(
    Effect.gen(function* () {
      const types = yield* ResponseTypes
      const grants = yield* Grants

      yield* types.add("code", {
        defaultMode: "query",
        carriesTokens: false,
        needsNonce: false,
        issuesCode: true,
        respond: ({ grant }) => Effect.map(grants.issueCode(grant), (code) => ({ code })),
      })
    }),
  )
}
