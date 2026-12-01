import { Duration, Schema } from "effect"
import { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import { AccountId, SecretHash } from "../identifier/Ids.ts"

export const LATE = Duration.days(1)

export const Performed = Schema.Struct({
  login: Schema.Boolean,
  select: Schema.Boolean,
  consent: Schema.Boolean,
})
export type Performed = typeof Performed.Type

export const nothingPerformed: Performed = { login: false, select: false, consent: false }

export const Question = Schema.TaggedUnion({
  Login: { current: Schema.optionalKey(AccountId) },
  Account: { current: AccountId },
  Consent: { account: AccountId },
})
export type Question = typeof Question.Type

export const Interaction = Schema.Struct({
  browser: SecretHash,
  request: AuthorizationRequest,
  performed: Performed,
  question: Question,
  expiresAt: Schema.DateTimeUtc,
})
export type Interaction = typeof Interaction.Type
