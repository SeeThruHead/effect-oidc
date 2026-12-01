import type { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Context, Effect, Layer } from "effect"
import {
  AuditLog,
  type AuditEntry,
  type AuditEvent,
  type AuditUnavailable,
  type Seen,
} from "../audit/AuditLog.ts"
import { Notices } from "../mail/Notices.ts"

type Arriving = Extract<AuditEvent, { readonly _tag: "LinkUsed" | "SignedIn" }>

const isArrival = ({ event }: AuditEntry): boolean =>
  event._tag === "SignedIn" || event._tag === "LinkUsed"

const isSameBrowser =
  (seen: Seen) =>
  ({ address, agent }: AuditEntry): boolean =>
    address === seen.address && agent === seen.agent

export const isSomewhereNew = (before: ReadonlyArray<AuditEntry>, seen: Seen): boolean => {
  const arrivals = before.filter(isArrival)
  if (arrivals.length === 0) return false

  return !arrivals.some(isSameBrowser(seen))
}

export class SignInLog extends Context.Service<
  SignInLog,
  {
    readonly record: (
      event: Arriving,
      account: AccountId,
      seen: Seen,
    ) => Effect.Effect<void, AuditUnavailable>
  }
>()("@effect-oidc/product/SignInLog") {
  static readonly layer = Layer.effect(
    SignInLog,
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const notices = yield* Notices

      const record = Effect.fn("SignInLog.record")(function* (
        event: Arriving,
        account: AccountId,
        seen: Seen,
      ) {
        const before = yield* audit.ofAccount(account)
        yield* audit.append(event, account, seen)
        if (isSomewhereNew(before, seen)) yield* notices.arrived(account, seen)
      })

      return SignInLog.of({ record })
    }),
  )
}
