import { all, any, not, on, type Decision } from "../../rule/Rule.ts"

export type SignInFacts = {
  readonly signedIn: boolean
  readonly tooOld: boolean
  readonly otherSubject: boolean
  readonly promptNone: boolean
  readonly promptLogin: boolean
  readonly promptSelect: boolean
  readonly promptConsent: boolean
  readonly loginDone: boolean
  readonly selectDone: boolean
  readonly consentDone: boolean
  readonly consentCovers: boolean
}

const given = on<SignInFacts>()

const askedAgain = any(given.flag("promptLogin"), given.flag("tooOld"))

const needsLogin = any(
  not(given.flag("signedIn")),
  given.flag("otherSubject"),
  all(askedAgain, not(given.flag("loginDone"))),
)

const needsSelection = all(
  given.flag("promptSelect"),
  not(given.flag("selectDone")),
  not(given.flag("loginDone")),
)

const needsConsent = any(
  not(given.flag("consentCovers")),
  all(given.flag("promptConsent"), not(given.flag("consentDone"))),
)

export type SignInOutcome =
  | "LoginRequired"
  | "AskLogin"
  | "AskAccount"
  | "ConsentRequired"
  | "AskConsent"
  | "Proceed"

export const signIn: Decision<SignInOutcome> = {
  clauses: [
    { when: all(needsLogin, given.flag("promptNone")), outcome: "LoginRequired", set: {} },
    {
      when: all(given.flag("otherSubject"), given.flag("loginDone")),
      outcome: "LoginRequired",
      set: {},
    },
    { when: needsLogin, outcome: "AskLogin", set: {} },
    { when: needsSelection, outcome: "AskAccount", set: {} },
    { when: all(needsConsent, given.flag("promptNone")), outcome: "ConsentRequired", set: {} },
    { when: needsConsent, outcome: "AskConsent", set: {} },
  ],
  otherwise: "Proceed",
  set: {},
}
