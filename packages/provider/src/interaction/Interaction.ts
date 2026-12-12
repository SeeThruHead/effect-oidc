import { Duration, Schema } from "effect"
import { constUndefined } from "effect/Function"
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

export const isLogin = Question.isAnyOf(["Login"])

export const isAccount = Question.isAnyOf(["Account"])

export const isConsent = Question.isAnyOf(["Consent"])

export const againOf = Question.match({
  Login: ({ current }) => current,
  Account: constUndefined,
  Consent: constUndefined,
})

const currentOf = ({ current }: { readonly current?: AccountId }): AccountId | undefined => current

export const accountOf = Question.match({
  Login: currentOf,
  Account: currentOf,
  Consent: ({ account }): AccountId | undefined => account,
})

export const Interaction = Schema.Struct({
  browser: SecretHash,
  request: AuthorizationRequest,
  performed: Performed,
  question: Question,
  expiresAt: Schema.DateTimeUtc,
})
export type Interaction = typeof Interaction.Type
