import { all, any, not, on, type Decision } from "../rule/Rule.ts"

export type GrantFacts = {
  readonly active: boolean
  readonly redeemed: boolean
  readonly generation: number
  readonly grantClient: string
}

export type RedeemFacts = GrantFacts & {
  readonly now: number
  readonly expiresAt: number
  readonly client: string
  readonly grantRedirectUri: string
  readonly redirectUri: string
  readonly challenged: boolean
  readonly verified: boolean
  readonly challenge: string
  readonly verifierDigest: string
}

export type RotateFacts = GrantFacts & {
  readonly now: number
  readonly expiresAt: number
  readonly client: string
  readonly presented: number
}

export type RevokeFacts = GrantFacts & { readonly client: string }

export type UseFacts = GrantFacts & { readonly now: number; readonly expiresAt: number }

const redeemOn = on<RedeemFacts>()

const verifierMatches = any(
  all(
    redeemOn.flag("challenged"),
    redeemOn.flag("verified"),
    redeemOn.same("challenge", "verifierDigest"),
  ),
  all(not(redeemOn.flag("challenged")), not(redeemOn.flag("verified"))),
)

export const redeem: Decision<
  | "WrongClient"
  | "WrongRedirectUri"
  | "WrongVerifier"
  | "Revoked"
  | "Replayed"
  | "Expired"
  | "Redeemed"
> = {
  clauses: [
    { when: not(redeemOn.same("grantClient", "client")), outcome: "WrongClient", set: {} },
    {
      when: not(redeemOn.same("grantRedirectUri", "redirectUri")),
      outcome: "WrongRedirectUri",
      set: {},
    },
    { when: not(verifierMatches), outcome: "WrongVerifier", set: {} },
    { when: not(redeemOn.flag("active")), outcome: "Revoked", set: {} },
    { when: redeemOn.flag("redeemed"), outcome: "Replayed", set: { active: false } },
    { when: not(redeemOn.less("now", "expiresAt")), outcome: "Expired", set: {} },
  ],
  otherwise: "Redeemed",
  set: { redeemed: true },
}

const rotateOn = on<RotateFacts>()

export const rotate: Decision<"WrongClient" | "Revoked" | "Reused" | "Expired" | "Rotated"> = {
  clauses: [
    { when: not(rotateOn.same("grantClient", "client")), outcome: "WrongClient", set: {} },
    { when: not(rotateOn.flag("active")), outcome: "Revoked", set: {} },
    {
      when: not(rotateOn.equal("presented", "generation")),
      outcome: "Reused",
      set: { active: false },
    },
    { when: not(rotateOn.less("now", "expiresAt")), outcome: "Expired", set: {} },
  ],
  otherwise: "Rotated",
  set: { generation: rotateOn.plus("generation", 1) },
}

const revokeOn = on<RevokeFacts>()

export const revoke: Decision<"WrongClient" | "Revoked"> = {
  clauses: [{ when: not(revokeOn.same("grantClient", "client")), outcome: "WrongClient", set: {} }],
  otherwise: "Revoked",
  set: { active: false },
}

export type StandFacts = {
  readonly hasAccount: boolean
  readonly now: number
  readonly until: number
  readonly asOf: number
  readonly ended: number
  readonly sessionEnded: boolean
  readonly keepsWorking: boolean
}

const standOn = on<StandFacts>()

export const stand: Decision<"AccountGone" | "Ended" | "Stands"> = {
  clauses: [
    { when: not(standOn.flag("hasAccount")), outcome: "AccountGone", set: {} },
    { when: standOn.less("asOf", "ended"), outcome: "Ended", set: {} },
    { when: not(standOn.less("now", "until")), outcome: "Ended", set: {} },
    {
      when: all(standOn.flag("sessionEnded"), not(standOn.flag("keepsWorking"))),
      outcome: "Ended",
      set: {},
    },
  ],
  otherwise: "Stands",
  set: {},
}

const useOn = on<UseFacts>()

export const use: Decision<"Revoked" | "Expired" | "Usable"> = {
  clauses: [
    { when: not(useOn.flag("active")), outcome: "Revoked", set: {} },
    { when: not(useOn.less("now", "expiresAt")), outcome: "Expired", set: {} },
  ],
  otherwise: "Usable",
  set: {},
}

export type UseRefreshFacts = UseFacts & { readonly presented: number }

const useRefreshOn = on<UseRefreshFacts>()

export const useRefresh: Decision<"Revoked" | "Superseded" | "Expired" | "Usable"> = {
  clauses: [
    { when: not(useRefreshOn.flag("active")), outcome: "Revoked", set: {} },
    { when: not(useRefreshOn.equal("presented", "generation")), outcome: "Superseded", set: {} },
    { when: not(useRefreshOn.less("now", "expiresAt")), outcome: "Expired", set: {} },
  ],
  otherwise: "Usable",
  set: {},
}
