import { Endings, type EndingsUnavailable } from "../account/Endings.ts"
import type { Client } from "../client/Client.ts"
import { ClientRegistry, type ClientRegistryError } from "../client/ClientRegistry.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { keepsWorking, type Grant } from "../grant/Grant.ts"
import { Grants, type GrantsUnavailable } from "../grant/Grants.ts"
import type { AccountId, ClientId, SessionId } from "../identifier/Ids.ts"
import * as Feature from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import { Sessions, type Session, type SessionsUnavailable } from "../session/Sessions.ts"
import { Array, Context, DateTime, Effect, Layer, Schema } from "effect"

export class LogoutStepFailed extends Schema.TaggedError<
  LogoutStepFailed,
  { readonly brand: unique symbol }
>()("LogoutStepFailed", { cause: Schema.Defect() }) {}

export type Left = { readonly client: Client; readonly sessions: ReadonlyArray<SessionId> }

export type Ended = {
  readonly account: AccountId
  readonly scope: "Session" | "Account"
  readonly left: ReadonlyArray<Left>
}

export type Frames = ReadonlyArray<string>

export type LogoutStep = (ended: Ended) => Effect.Effect<Frames, LogoutStepFailed>

export type LogoutError =
  | ClientRegistryError
  | EndingsUnavailable
  | GrantsUnavailable
  | LogoutStepFailed
  | SessionsUnavailable

export type EndAccountOptions = { readonly keep?: Session }

export const LogoutSteps = Feature.slot<LogoutStep>("LogoutSteps")

const isActive = ({ status }: Grant): boolean => status === "Active"

const isOf =
  (client: ClientId) =>
  (grant: Grant): boolean =>
    grant.client === client

export class Logout extends Context.Service<
  Logout,
  {
    readonly end: (session: Session) => Effect.Effect<Frames, LogoutError>
    readonly endAccount: (
      account: AccountId,
      options?: EndAccountOptions,
    ) => Effect.Effect<Frames, LogoutError>
    readonly endApp: (account: AccountId, client: ClientId) => Effect.Effect<Frames, LogoutError>
  }
>()("@effect-oidc/provider/logout/Logout") {
  static readonly layer = Layer.effect(
    Logout,
    Effect.gen(function* () {
      const { lifetimes } = yield* ProviderConfig
      const endings = yield* Endings
      const grants = yield* Grants
      const sessions = yield* Sessions
      const clients = yield* ClientRegistry
      const steps = yield* Features.view(LogoutSteps)

      const leftBy = Effect.fnUntraced(function* (opened: ReadonlyArray<Grant>) {
        const ids = Array.dedupe(opened.map((grant) => grant.client))
        const found = yield* Effect.forEach(ids, (id) => clients.find(id))

        return Array.getSomes(found).map((client): Left => {
          const own = opened.filter(isOf(client.id))

          return {
            client,
            sessions: Array.dedupe(
              own.flatMap(({ session }) => (session === undefined ? [] : [session])),
            ),
          }
        })
      })

      const tell = Effect.fnUntraced(function* (ended: Ended) {
        const run = yield* steps.all
        const frames = yield* Effect.forEach(run, (step) => step(ended))

        return frames.flat()
      })

      const revoke = (closing: ReadonlyArray<Grant>) =>
        Effect.forEach(closing, (grant) => grants.revoke(grant.id), { discard: true })

      const mark = Effect.fnUntraced(function* ({ id, signIn }: Session) {
        const now = yield* DateTime.now
        const until = DateTime.addDuration(now, lifetimes.refreshToken)

        yield* endings.endSession({ account: signIn.account, session: id, until })
      })

      const end = Effect.fn("Logout.end")(function* (session: Session) {
        const { account } = session.signIn
        const opened = yield* grants.ofSession(session.id)
        const left = yield* leftBy(opened)
        const frames = yield* tell({ account, scope: "Session", left })
        yield* mark(session)

        const all = yield* grants.ofSession(session.id)
        const late = all.filter((grant) => !opened.some(isOf(grant.client)))
        const lateLeft = yield* leftBy(late)
        if (lateLeft.length > 0) yield* tell({ account, scope: "Session", left: lateLeft })
        yield* revoke(all.filter((grant) => !keepsWorking(grant)))
        yield* sessions.end(session)

        return frames
      })

      const endAccount = Effect.fn("Logout.endAccount")(function* (
        account: AccountId,
        { keep }: EndAccountOptions = {},
      ) {
        const open = yield* sessions.ofAccount(account)
        const ending = yield* endings.endAccount(account)
        if (keep !== undefined) yield* sessions.renew(keep, ending)

        const given = yield* grants.ofAccount(account)
        const closing = given.filter(isActive)
        const left = yield* leftBy(closing)
        const frames = yield* tell({ account, scope: "Account", left })
        yield* revoke(closing)
        const closed = open.filter(({ id }) => id !== keep?.id)
        yield* Effect.forEach(closed, sessions.end, { discard: true })

        return frames
      })

      const endApp = Effect.fn("Logout.endApp")(function* (account: AccountId, client: ClientId) {
        const given = yield* grants.ofAccount(account)
        const closing = given.filter((grant) => isActive(grant) && grant.client === client)
        yield* revoke(closing)
        const left = yield* leftBy(closing)
        if (left.length === 0) return []

        return yield* tell({ account, scope: "Account", left })
      })

      return Logout.of({ end, endAccount, endApp })
    }),
  ).pipe(Layer.provide(Endings.layer))
}
