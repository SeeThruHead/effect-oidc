import { Grants } from "@effect-oidc/core/Grants"
import { Grant, SignIn } from "@effect-oidc/core/Grant"
import { AccountId, GrantId, SessionId } from "@effect-oidc/core/Ids"
import { Sessions } from "@effect-oidc/core/Sessions"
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

    const endSessions = Effect.fnUntraced(function* (
      owner: AccountId,
      wanted: (session: SessionId) => boolean,
    ) {
      const open = yield* sessions.ofAccount(owner)
      const ending = open.filter(({ id }) => wanted(id))

      yield* Effect.forEach(ending, sessions.end, { discard: true })
    })

    const revokeGrants = Effect.fnUntraced(function* (owner: AccountId) {
      const given = yield* grants.ofAccount(owner)

      yield* Effect.forEach(given, ({ id }) => grants.revoke(id), { discard: true })
    })

    return SessionRpcs.of({
      "sessions.list": Effect.fn("SessionRpcs.listSessions")(function* (payload) {
        const open = yield* sessions.ofAccount(payload.account)

        return open.map(({ expiresAt, id, signIn }) => ({ id, signIn, expiresAt }))
      }, unavailable),
      "sessions.end": Effect.fn("SessionRpcs.endSession")(function* (payload) {
        yield* endSessions(payload.account, (id) => id === payload.session)
      }, unavailable),
      "grants.list": Effect.fn("SessionRpcs.listGrants")(function* (payload) {
        const given = yield* grants.ofAccount(payload.account)

        return given.filter(({ status }) => status === "Active")
      }, unavailable),
      "grants.revoke": ({ grant }) => unavailable(grants.revoke(grant)),
      "account.signOutEverywhere": Effect.fn("SessionRpcs.signOutEverywhere")(function* (payload) {
        yield* endSessions(payload.account, () => true)
        yield* revokeGrants(payload.account)
      }, unavailable),
    })
  }),
)
