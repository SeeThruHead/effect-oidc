import { Context, DateTime, Effect, Layer, Option, Record, Schema } from "effect"
import { Endings, type Ending } from "../account/Endings.ts"
import { SignIn, beganAsOf } from "../grant/Grant.ts"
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

const isEnded = ({ id, signIn }: Session, { sessions, times }: Ending): boolean =>
  beganAsOf(signIn) < times || Record.has(sessions, id)

export type Started = { readonly session: Session; readonly token: SessionToken }

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new SessionsUnavailable({ cause }))

export class Sessions extends Context.Service<
  Sessions,
  {
    readonly start: (signIn: SignIn) => Effect.Effect<Started, SessionsUnavailable>
    readonly find: (
      token: SessionToken,
    ) => Effect.Effect<Option.Option<Session>, SessionsUnavailable>
    readonly end: (session: Session) => Effect.Effect<void, SessionsUnavailable>
    readonly renew: (session: Session, ending: Ending) => Effect.Effect<void, SessionsUnavailable>
    readonly ofAccount: (
      account: AccountId,
    ) => Effect.Effect<ReadonlyArray<Session>, SessionsUnavailable>
  }
>()("@effect-oidc/provider/session/Sessions") {
  static readonly layer = Layer.effect(
    Sessions,
    Effect.gen(function* () {
      const { lifetimes } = yield* ProviderConfig
      const endings = yield* Endings
      const secrets = yield* Secrets
      const table = yield* Table.make("sessions", Session)

      const start = Effect.fn("Sessions.start")(function* (wanted: SignIn) {
        const ending = yield* endings.of(wanted.account)
        const signIn: SignIn = { ...wanted, asOf: wanted.asOf ?? ending.times }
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
        if (!DateTime.isLessThan(now, session.expiresAt)) return false

        const ending = yield* endings.of(session.signIn.account)

        return !isEnded(session, ending)
      })

      const find = Effect.fn("Sessions.find")(function* (token: SessionToken) {
        const found = yield* Effect.flatMap(secrets.hash(token), table.find)
        if (Option.isNone(found)) return Option.none()

        return (yield* isLive(found.value)) ? found : Option.none()
      }, unavailable)

      const end = (session: Session) => Effect.asVoid(unavailable(table.remove(session.token)))

      const renew = Effect.fn("Sessions.renew")(function* ({ token }: Session, { times }: Ending) {
        yield* table.change(token, (session) => ({
          value:
            beganAsOf(session.signIn) === times - 1
              ? { ...session, signIn: { ...session.signIn, asOf: times } }
              : session,
          result: undefined,
        }))
      }, unavailable)

      const ofAccount = Effect.fn("Sessions.ofAccount")(function* (account: AccountId) {
        const sessions = yield* table.tagged(`account:${account}`)

        return yield* Effect.filter(sessions, isLive)
      }, unavailable)

      return Sessions.of({ start, find, end, renew, ofAccount })
    }),
  ).pipe(Layer.provide(Endings.layer))
}
