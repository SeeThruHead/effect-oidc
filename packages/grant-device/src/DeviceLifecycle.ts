import { any, not, on, type Decision } from "@effect-oidc/core/Rule"

export const SLOWER_BY_SECONDS = 5

export type DeviceFacts = {
  readonly approved: boolean
  readonly denied: boolean
  readonly redeemed: boolean
  readonly interval: number
  readonly nextPollAt: number
  readonly expiresAt: number
  readonly deviceClient: string
}

export type AnswerFacts = DeviceFacts & { readonly now: number }

export type PollFacts = AnswerFacts & {
  readonly client: string
  readonly nextIfPolled: number
}

const answerOn = on<AnswerFacts>()

const isAnswered = any(answerOn.flag("approved"), answerOn.flag("denied"))

const closed = [
  { when: not(answerOn.less("now", "expiresAt")), outcome: "Expired" as const, set: {} },
  { when: isAnswered, outcome: "Answered" as const, set: {} },
]

export const approve: Decision<"Expired" | "Answered" | "Approved"> = {
  clauses: closed,
  otherwise: "Approved",
  set: { approved: true },
}

export const deny: Decision<"Expired" | "Answered" | "Denied"> = {
  clauses: closed,
  otherwise: "Denied",
  set: { denied: true },
}

const pollOn = on<PollFacts>()

export const poll: Decision<
  "WrongClient" | "Used" | "Expired" | "TooSoon" | "Denied" | "Pending" | "Redeemed"
> = {
  clauses: [
    { when: not(pollOn.same("deviceClient", "client")), outcome: "WrongClient", set: {} },
    { when: pollOn.flag("redeemed"), outcome: "Used", set: {} },
    { when: not(pollOn.less("now", "expiresAt")), outcome: "Expired", set: {} },
    {
      when: pollOn.less("now", "nextPollAt"),
      outcome: "TooSoon",
      set: {
        interval: pollOn.plus("interval", SLOWER_BY_SECONDS),
        nextPollAt: pollOn.plus("nextIfPolled", SLOWER_BY_SECONDS),
      },
    },
    { when: pollOn.flag("denied"), outcome: "Denied", set: {} },
    {
      when: not(pollOn.flag("approved")),
      outcome: "Pending",
      set: { nextPollAt: pollOn.number("nextIfPolled") },
    },
  ],
  otherwise: "Redeemed",
  set: { redeemed: true },
}
