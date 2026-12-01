import { all, any, not, on, type Decision } from "../rule/Rule.ts"

export type HeldFacts = {
  readonly taken: boolean
  readonly dropped: boolean
  readonly ended: boolean
  readonly now: number
  readonly expiresAt: number
  readonly isItsOwn: boolean
  readonly promptNone: boolean
  readonly promptLogin: boolean
  readonly otherHint: boolean
  readonly signedIn: boolean
  readonly otherAccount: boolean
}

const given = on<HeldFacts>()

const isOver = any(
  given.flag("taken"),
  given.flag("dropped"),
  given.flag("ended"),
  not(given.less("now", "expiresAt")),
)

const isAnothers = all(given.flag("signedIn"), given.flag("otherAccount"))

const isSuperseded = any(isAnothers, all(given.flag("signedIn"), not(given.flag("isItsOwn"))))

const isUnfit = any(
  given.flag("promptNone"),
  given.flag("otherHint"),
  all(given.flag("promptLogin"), not(given.flag("isItsOwn"))),
)

export const take: Decision<"Gone" | "Contested" | "Superseded" | "Kept" | "Taken"> = {
  clauses: [
    { when: isOver, outcome: "Gone", set: {} },
    { when: all(given.flag("promptNone"), isAnothers), outcome: "Contested", set: {} },
    {
      when: all(isSuperseded, not(given.flag("promptNone"))),
      outcome: "Superseded",
      set: { taken: true },
    },
    { when: isUnfit, outcome: "Kept", set: {} },
  ],
  otherwise: "Taken",
  set: { taken: true },
}
