import { Grants } from "../grant/Grants.ts"
import { Grant, SignIn } from "../grant/Grant.ts"
import { AccountId, GrantId, SessionId } from "../identifier/Ids.ts"
import { Logout } from "../logout/Logout.ts"
import { Sessions } from "../session/Sessions.ts"
import { Effect, Schema } from "effect"
import { Rpc, RpcGroup } from "effect/rpc"

export class AccountStateUnavailable extends Schema.TaggedError<
  AccountStateUnavailable,
  { readonly brand: unique symbol }
>()("AccountStateUnavailable", {}) {}

export const SessionView = Schema.Struct({
  id: SessionId,
  signIn: SignIn,
  expiresAt: Schema.DateTimeUtc,
})

const account = { account: AccountId }

const error = AccountStateUnavailable

export class SessionRpcs extends RpcGroup.make(
  Rpc.make("sessions.list", { payload: account, success: Schema.Array(SessionView), error }),
  Rpc.make("sessions.end", { payload: { account: AccountId, session: SessionId }, error }),
  Rpc.make("grants.list", { payload: account, success: Schema.Array(Grant), error }),
  Rpc.make("grants.revoke", { payload: { grant: GrantId }, error }),
  Rpc.make("account.signOutEverywhere", { payload: account, error }),
) {}

const unavailable = Effect.mapError(() => new AccountStateUnavailable())

export const layer = SessionRpcs.toLayer(
  Effect.gen(function* () {
    const sessions = yield* Sessions
    const grants = yield* Grants
    const logout = yield* Logout

    return SessionRpcs.of({
      "sessions.list": Effect.fn("SessionRpcs.listSessions")(function* (payload) {
        const open = yield* sessions.ofAccount(payload.account)

        return open.map(({ expiresAt, id, signIn }) => ({ id, signIn, expiresAt }))
      }, unavailable),
      "sessions.end": Effect.fn("SessionRpcs.endSession")(function* (payload) {
        const open = yield* sessions.ofAccount(payload.account)
        const ending = open.filter(({ id }) => id === payload.session)

        yield* Effect.forEach(ending, logout.end, { discard: true })
      }, unavailable),
      "grants.list": Effect.fn("SessionRpcs.listGrants")(function* (payload) {
        const given = yield* grants.ofAccount(payload.account)

        return given.filter(({ status }) => status === "Active")
      }, unavailable),
      "grants.revoke": ({ grant }) => unavailable(grants.revoke(grant)),
      "account.signOutEverywhere": Effect.fn("SessionRpcs.signOutEverywhere")(function* (payload) {
        yield* logout.endAccount(payload.account)
      }, unavailable),
    })
  }),
)
