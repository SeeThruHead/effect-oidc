import { Context, Effect } from "effect"
import type { AuthorizationRequest } from "./AuthorizationRequest.ts"
import type { Client } from "../client/Client.ts"
import type { Grant } from "../grant/Grant.ts"
import { Grants, type GrantsUnavailable } from "../grant/Grants.ts"
import type { AccountGone, IdTokenUnavailable } from "../token/IdTokens.ts"
import * as Feature from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import type { Fields } from "./ResponseMode.ts"
import { words } from "../internal/SpaceDelimited.ts"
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

export const ResponseTypes = Feature.slot<ResponseType>("ResponseTypes")

export class CodeResponse extends Context.Service<CodeResponse, Feature.Feature>()(
  "@effect-oidc/provider/authorization/CodeResponse",
) {
  static readonly layer = Features.layer(
    CodeResponse,
    Effect.map(Grants, (grants) => [
      ResponseTypes.entry(
        "code",
        {
          defaultMode: "query",
          carriesTokens: false,
          needsNonce: false,
          issuesCode: true,
          respond: ({ grant }) => Effect.map(grants.issueCode(grant), (code) => ({ code })),
        },
        0,
      ),
    ]),
  )
}
