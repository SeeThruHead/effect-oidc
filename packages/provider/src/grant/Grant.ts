import { DateTime, Record, Schema } from "effect"
import { ClaimsRequest } from "../account/Claims.ts"
import { AccountId, ClientId, CodeChallenge, GrantId, Scope, SessionId } from "../identifier/Ids.ts"
import type { Ending } from "../account/Endings.ts"
import type { GrantFacts, StandFacts } from "./Lifecycle.ts"
import { Extensions } from "../authorization/RequestExtensions.ts"
import { RedirectUri } from "../identifier/Uris.ts"

export const SignIn = Schema.Struct({
  account: AccountId,
  at: Schema.DateTimeUtc,
  acr: Schema.optionalKey(Schema.String),
  amr: Schema.optionalKey(Schema.Array(Schema.String)),
  asOf: Schema.optionalKey(Schema.Int),
})
export type SignIn = typeof SignIn.Type

export const CodeBinding = Schema.Struct({
  redirectUri: RedirectUri,
  challenge: Schema.optionalKey(CodeChallenge),
})
export type CodeBinding = typeof CodeBinding.Type

export const Grant = Schema.Struct({
  id: GrantId,
  client: ClientId,
  signIn: Schema.optionalKey(SignIn),
  session: Schema.optionalKey(SessionId),
  until: Schema.optionalKey(Schema.DateTimeUtc),
  scopes: Schema.Array(Scope),
  nonce: Schema.optionalKey(Schema.String),
  claims: Schema.optionalKey(ClaimsRequest),
  binding: Schema.optionalKey(CodeBinding),
  extensions: Schema.optionalKey(Extensions),
  issuedAt: Schema.DateTimeUtc,
  status: Schema.Literals(["Active", "Revoked"]),
  code: Schema.Literals(["Unused", "Redeemed"]),
  generation: Schema.Int,
})
export type Grant = typeof Grant.Type

export const factsOf = (grant: Grant): GrantFacts => ({
  active: grant.status === "Active",
  redeemed: grant.code === "Redeemed",
  generation: grant.generation,
  grantClient: grant.client,
})

export const worksOffline = (scopes: ReadonlyArray<Scope>): boolean =>
  scopes.some((scope) => scope === "offline_access")

export const keepsWorking = ({ scopes }: Grant): boolean => worksOffline(scopes)

export const endsBy = ({ until }: Grant, at: DateTime.Utc): DateTime.Utc =>
  until === undefined ? at : DateTime.min(until, at)

export type Known = Ending & { readonly hasAccount: boolean; readonly now: DateTime.Utc }

export const beganAsOf = ({ asOf = 0 }: SignIn): number => asOf

export const standOf = (
  grant: Grant,
  signIn: SignIn,
  { hasAccount, now, sessions, times }: Known,
): StandFacts => ({
  hasAccount,
  now: DateTime.toEpochMillis(now),
  until: grant.until === undefined ? Infinity : DateTime.toEpochMillis(grant.until),
  asOf: beganAsOf(signIn),
  ended: times,
  sessionEnded: grant.session !== undefined && Record.has(sessions, grant.session),
  keepsWorking: keepsWorking(grant),
})

export const withFacts = (grant: Grant, facts: GrantFacts): Grant => ({
  ...grant,
  status: facts.active ? "Active" : "Revoked",
  code: facts.redeemed ? "Redeemed" : "Unused",
  generation: facts.generation,
})
