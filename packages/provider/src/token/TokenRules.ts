import { Array, Context, Effect, Layer, Record } from "effect"
import type { ClaimSet } from "../account/Claims.ts"
import type { Client } from "../client/Client.ts"
import type { Presented } from "../client/ClientAuthentication.ts"
import type { Bound } from "./Confirmations.ts"
import type { Grant } from "../grant/Grant.ts"
import type { Scope } from "../identifier/Ids.ts"
import type { DpopNonceRequired, InvalidDpopProof, InvalidGrant } from "../endpoint/OAuthError.ts"
import type { ExtensionError } from "../authorization/RequestExtensions.ts"
import * as Registry from "../registry/Registry.ts"

export type TokenRequest = {
  readonly client: Client
  readonly grant: Grant
  readonly scopes: ReadonlyArray<Scope>
  readonly presented: Presented
  readonly bound?: Bound
}

export type TokenChange = {
  readonly scopes?: ReadonlyArray<Scope>
  readonly claims?: ClaimSet
  readonly response?: ClaimSet
  readonly bound?: Bound
}

export type TokenRuleError = DpopNonceRequired | ExtensionError | InvalidDpopProof | InvalidGrant

export type TokenRule = (request: TokenRequest) => Effect.Effect<TokenChange, TokenRuleError>

export type AccessContent = {
  readonly scopes: ReadonlyArray<Scope>
  readonly claims: ClaimSet
  readonly response: ClaimSet
  readonly bound: Bound
}

export const contentWith = (content: AccessContent, change: TokenChange): AccessContent => ({
  scopes: Array.intersection(content.scopes, change.scopes ?? content.scopes),
  claims: { ...content.claims, ...change.claims },
  response: { ...content.response, ...change.response },
  bound: { ...content.bound, ...change.bound },
})

export const keepsBinding = (required: Bound, given: Bound): boolean =>
  Record.toEntries(required).every(([name, value]) => given[name] === value)

export const claimsOf = ({ bound, claims }: AccessContent): ClaimSet =>
  Record.isEmptyRecord(bound) ? claims : { ...claims, cnf: { ...bound } }

export class TokenRules extends Context.Service<TokenRules, Registry.Registry<TokenRule>>()(
  "@effect-oidc/provider/token/TokenRules",
) {
  static readonly layer = Layer.effect(TokenRules, Registry.make<TokenRule>("TokenRules"))
}
