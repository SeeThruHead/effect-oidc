import { all, any, not, on, type Decision } from "../rule/Rule.ts"

export type HeldFacts = {
  readonly taken: boolean
  readonly now: number
  readonly expiresAt: number
  readonly isItsOwn: boolean
  readonly promptNone: boolean
  readonly promptLogin: boolean
  readonly signedIn: boolean
  readonly otherAccount: boolean
}

const given = on<HeldFacts>()

const isSuperseded = all(
  given.flag("signedIn"),
  any(given.flag("otherAccount"), not(given.flag("isItsOwn"))),
)

export const take: Decision<"Gone" | "Superseded" | "Kept" | "Taken"> = {
  clauses: [
    { when: given.flag("taken"), outcome: "Gone", set: {} },
    { when: not(given.less("now", "expiresAt")), outcome: "Gone", set: {} },
    { when: isSuperseded, outcome: "Superseded", set: { taken: true } },
    { when: given.flag("promptNone"), outcome: "Kept", set: {} },
    {
      when: all(given.flag("promptLogin"), not(given.flag("isItsOwn"))),
      outcome: "Kept",
      set: {},
    },
  ],
  otherwise: "Taken",
  set: { taken: true },
}
