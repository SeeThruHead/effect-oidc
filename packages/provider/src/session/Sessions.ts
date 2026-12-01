import { Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { SignIn } from "../grant/Grant.ts"
import { SecretHash, SessionId, SessionToken, type AccountId } from "../identifier/Ids.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"

export class SessionsUnavailable extends Schema.TaggedError<
  SessionsUnavailable,
  { readonly brand: unique symbol }
>()("SessionsUnavailable", { cause: Schema.Defect() }) {}

export const Session = Schema.Struct({
  id: SessionId,
  token: SecretHash,
  signIn: SignIn,
  expiresAt: Schema.DateTimeUtc,
})
export type Session = typeof Session.Type

export type Started = { readonly session: Session; readonly token: SessionToken }

const unavailable = Effect.mapError((cause: unknown) => new SessionsUnavailable({ cause }))

export class Sessions extends Context.Service<
  Sessions,
  {
    readonly start: (signIn: SignIn) => Effect.Effect<Started, SessionsUnavailable>
    readonly find: (
      token: SessionToken,
    ) => Effect.Effect<Option.Option<Session>, SessionsUnavailable>
    readonly end: (session: Session) => Effect.Effect<void, SessionsUnavailable>
    readonly ofAccount: (
      account: AccountId,
    ) => Effect.Effect<ReadonlyArray<Session>, SessionsUnavailable>
  }
>()("@effect-oidc/provider/session/Sessions") {
  static readonly layer = Layer.effect(
    Sessions,
    Effect.gen(function* () {
      const { lifetimes } = yield* ProviderConfig
      const secrets = yield* Secrets
      const table = yield* Table.make("sessions", Session)

      const start = Effect.fn("Sessions.start")(function* (signIn: SignIn) {
        const now = yield* DateTime.now
        const token = yield* secrets.mint((text) => SessionToken.make(text))
        const id = yield* secrets.mintId((text) => SessionId.make(text))
        const session: Session = {
          id,
          token: yield* secrets.hash(token),
          signIn,
          expiresAt: DateTime.addDuration(now, lifetimes.session),
        }

        yield* table.insert(session.token, session, {
          tags: [`account:${signIn.account}`],
          expiresAt: session.expiresAt,
        })

        return { session, token }
      }, unavailable)

      const isLive = Effect.fnUntraced(function* (session: Session) {
        const now = yield* DateTime.now

        return DateTime.isLessThan(now, session.expiresAt)
      })

      const find = Effect.fn("Sessions.find")(function* (token: SessionToken) {
        const found = yield* Effect.flatMap(secrets.hash(token), table.find)
        if (Option.isNone(found)) return Option.none()

        return (yield* isLive(found.value)) ? found : Option.none()
      }, unavailable)

      const end = (session: Session) => Effect.asVoid(unavailable(table.remove(session.token)))

      const ofAccount = Effect.fn("Sessions.ofAccount")(function* (account: AccountId) {
        const sessions = yield* table.tagged(`account:${account}`)

        return yield* Effect.filter(sessions, isLive)
      }, unavailable)

      return Sessions.of({ start, find, end, ofAccount })
    }),
  )
}
