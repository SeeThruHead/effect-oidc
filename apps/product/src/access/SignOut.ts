import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import type { AccountId, SessionId } from "@effect-oidc/provider/identifier/Ids"
import { Logout, type Frames } from "@effect-oidc/provider/logout/Logout"
import { Sessions, type Session } from "@effect-oidc/provider/session/Sessions"
import { Array, Context, Effect, Layer, Option, Schema } from "effect"
import { Settings } from "../app/Settings.ts"
import type { User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { mayUse } from "./ClientAccess.ts"

export class SignOutFailed extends Schema.TaggedError<
  SignOutFailed,
  { readonly brand: unique symbol }
>()("SignOutFailed", { cause: Schema.Defect() }) {}

const failing = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new SignOutFailed({ cause }))

export class SignOut extends Context.Service<
  SignOut,
  {
    readonly everywhere: (account: AccountId) => Effect.Effect<Frames, SignOutFailed>
    readonly session: (session: Session) => Effect.Effect<void, SignOutFailed>
    readonly disabled: (account: AccountId) => Effect.Effect<void, SignOutFailed>
    readonly changedCredentials: (
      account: AccountId,
      from: Option.Option<SessionId>,
    ) => Effect.Effect<void, SignOutFailed>
    readonly fromLostApps: (user: User) => Effect.Effect<void, SignOutFailed>
    readonly everyoneFromLostApps: Effect.Effect<void, SignOutFailed>
  }
>()("@effect-oidc/product/SignOut") {
  static readonly layer = Layer.effect(
    SignOut,
    Effect.gen(function* () {
      const { signOut } = yield* Settings
      const clients = yield* ClientRegistry
      const grants = yield* Grants
      const logout = yield* Logout
      const sessions = yield* Sessions
      const users = yield* Users

      const everywhere = Effect.fn("SignOut.everywhere")(
        (account: AccountId) => logout.endAccount(account),
        failing,
      )

      const session = Effect.fn("SignOut.session")(function* (ending: Session) {
        yield* logout.end(ending)
      }, failing)

      const disabled = Effect.fn("SignOut.disabled")(function* (account: AccountId) {
        if (signOut.whenDisabled) yield* logout.endAccount(account)
      }, failing)

      const changedCredentials = Effect.fn("SignOut.changedCredentials")(function* (
        account: AccountId,
        from: Option.Option<SessionId>,
      ) {
        if (!signOut.whenCredentialsChange) return

        const open = yield* sessions.ofAccount(account)
        const keep = open.find(({ id }) => Option.contains(from, id))
        yield* logout.endAccount(account, keep === undefined ? {} : { keep })
      }, failing)

      const isLostBy = (user: User) => (client: Parameters<typeof clients.find>[0]) =>
        Effect.map(
          clients.find(client),
          Option.exists((known) => !mayUse(known, user)),
        )

      const fromLostApps = Effect.fn("SignOut.fromLostApps")(function* (user: User) {
        if (!signOut.whenAccessIsLost) return

        const given = yield* grants.ofAccount(user.id)
        const active = given.filter(({ status }) => status === "Active")
        const used = Array.dedupe(active.map(({ client }) => client))
        const lost = yield* Effect.filter(used, isLostBy(user))

        yield* Effect.forEach(lost, (client) => logout.endApp(user.id, client), { discard: true })
      }, failing)

      const everyoneFromLostApps = Effect.gen(function* () {
        if (!signOut.whenAccessIsLost) return

        const everyone = yield* users.list
        yield* Effect.forEach(everyone, fromLostApps, { discard: true })
      }).pipe(failing, Effect.withSpan("SignOut.everyoneFromLostApps"))

      return SignOut.of({
        everywhere,
        session,
        disabled,
        changedCredentials,
        fromLostApps,
        everyoneFromLostApps,
      })
    }),
  )
}
