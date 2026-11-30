import { Array, Context, Effect, Layer } from "effect"
import type { ClaimSet } from "./Claims.ts"
import type { Client } from "./Client.ts"
import type { Presented } from "./ClientAuthentication.ts"
import type { Grant } from "./Grant.ts"
import type { Scope } from "./Ids.ts"
import type { ExtensionError } from "./RequestExtensions.ts"
import * as Registry from "./Registry.ts"

export type TokenRequest = {
  readonly client: Client
  readonly grant: Grant
  readonly scopes: ReadonlyArray<Scope>
  readonly presented: Presented
}

export type TokenChange = {
  readonly scopes?: ReadonlyArray<Scope>
  readonly claims?: ClaimSet
  readonly response?: ClaimSet
}

export type TokenRuleError = ExtensionError

export type TokenRule = (request: TokenRequest) => Effect.Effect<TokenChange, TokenRuleError>

export type AccessContent = {
  readonly scopes: ReadonlyArray<Scope>
  readonly claims: ClaimSet
  readonly response: ClaimSet
}

export const contentWith = (content: AccessContent, change: TokenChange): AccessContent => ({
  scopes: Array.intersection(content.scopes, change.scopes ?? content.scopes),
  claims: { ...content.claims, ...change.claims },
  response: { ...content.response, ...change.response },
})

export class TokenRules extends Context.Service<TokenRules, Registry.Registry<TokenRule>>()(
  "@effect-oidc/core/TokenRules",
) {
  static readonly layer = Layer.effect(TokenRules, Registry.make<TokenRule>("TokenRules"))
}
