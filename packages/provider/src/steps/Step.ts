import { Schema } from "effect"
import { WebUrl } from "../identifier/Uris.ts"

export const StepId = Schema.String.pipe(Schema.brand("StepId"))
export type StepId = typeof StepId.Type

export const ProblemCode = Schema.Literals([
  "not_matched",
  "too_many_tries",
  "not_allowed",
  "unavailable",
  "expired",
])
export type ProblemCode = typeof ProblemCode.Type

export const Problem = Schema.Struct({ code: ProblemCode, words: Schema.String })
export type Problem = typeof Problem.Type

export const Method = Schema.Literals([
  "password",
  "passkey",
  "email_link",
  "code",
  "recovery",
  "sign_up",
])
export type Method = typeof Method.Type

export const Reason = Schema.Literals(["first", "prompt_login", "max_age", "again"])
export type Reason = typeof Reason.Type

export const App = Schema.Struct({
  name: Schema.String,
  logo: Schema.optionalKey(WebUrl),
  policy: Schema.optionalKey(WebUrl),
  terms: Schema.optionalKey(WebUrl),
})
export type App = typeof App.Type

export const Prompt = Schema.TaggedUnion({
  SignIn: { methods: Schema.Array(Method), problem: Schema.optionalKey(Problem) },
  SecondFactor: { methods: Schema.Array(Method), problem: Schema.optionalKey(Problem) },
  PasskeyChallenge: { options: Schema.Json, problem: Schema.optionalKey(Problem) },
  LinkSent: {},
})
export type Prompt = typeof Prompt.Type

const asked = {
  id: StepId,
  app: App,
  expiresAt: Schema.DateTimeUtc,
  uiLocales: Schema.Array(Schema.String),
}

export const Step = Schema.TaggedUnion({
  SignIn: {
    ...asked,
    reason: Reason,
    methods: Schema.Array(Method),
    loginHint: Schema.optionalKey(Schema.String),
    again: Schema.optionalKey(Schema.String),
    name: Schema.optionalKey(Schema.String),
    problem: Schema.optionalKey(Problem),
  },
  SecondFactor: { ...asked, methods: Schema.Array(Method), problem: Schema.optionalKey(Problem) },
  PasskeyChallenge: { ...asked, options: Schema.Json, problem: Schema.optionalKey(Problem) },
  LinkSent: { ...asked },
  ChooseAccount: { ...asked, current: Schema.String, name: Schema.optionalKey(Schema.String) },
  Consent: {
    ...asked,
    account: Schema.String,
    name: Schema.optionalKey(Schema.String),
    scopes: Schema.Array(Schema.String),
    details: Schema.Array(Schema.String),
  },
  Continue: { location: Schema.String },
  Gone: { next: Schema.optionalKey(Schema.String) },
  Failed: { problem: Problem },
})
export type Step = typeof Step.Type

export const Answer = Schema.TaggedUnion({
  Password: {
    username: Schema.String,
    password: Schema.Redacted(Schema.String),
    code: Schema.optionalKey(Schema.Redacted(Schema.String)),
  },
  Code: { code: Schema.Redacted(Schema.String) },
  Recovery: { code: Schema.Redacted(Schema.String) },
  PasskeyOptions: {},
  Passkey: { assertion: Schema.Json },
  EmailLink: { address: Schema.String },
  SignUp: { username: Schema.String, firstName: Schema.String, lastName: Schema.String },
  KeepAccount: {},
  OtherAccount: {},
  Consent: { scopes: Schema.Array(Schema.String) },
  Deny: {},
})
export type Answer = typeof Answer.Type

export const Answered = Schema.Struct({ step: StepId, answer: Answer })
export type Answered = typeof Answered.Type
