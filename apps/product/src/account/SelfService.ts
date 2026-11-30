import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import type { Grant } from "@effect-oidc/core/Grant"
import { Grants } from "@effect-oidc/core/Grants"
import type { GrantId, SessionId } from "@effect-oidc/core/Ids"
import { Sessions } from "@effect-oidc/core/Sessions"
import type { CredentialId } from "@effect-oidc/webauthn/Ids"
import { Passkeys, type Passkey } from "@effect-oidc/webauthn/Passkeys"
import { Context, Effect, Layer, Option } from "effect"
import { answering } from "../api/Answering.ts"
import { Refused, type AppView, type SessionView, type Unavailable } from "../api/Contract.ts"
import { SignOut } from "../access/SignOut.ts"
import { AuditLog, type AuditEntry, type Seen } from "../audit/AuditLog.ts"
import type { User } from "../users/User.ts"
import { Users } from "../users/Users.ts"

export type Person = { readonly user: User; readonly session: SessionId }

type Done<A> = Effect.Effect<A, Refused | Unavailable>

type Names = Pick<User, "firstName" | "lastName">

export class SelfService extends Context.Service<
  SelfService,
  {
    readonly rename: (me: User, names: Names) => Done<User>
    readonly passkeys: (me: User) => Done<ReadonlyArray<Passkey>>
    readonly renamePasskey: (me: User, id: CredentialId, name: string) => Done<void>
    readonly removePasskey: (me: User, id: CredentialId, seen: Seen) => Done<void>
    readonly sessions: (me: Person) => Done<ReadonlyArray<typeof SessionView.Type>>
    readonly endSession: (me: User, id: SessionId) => Done<void>
    readonly signOutEverywhere: (me: User, seen: Seen) => Done<void>
    readonly apps: (me: User) => Done<ReadonlyArray<typeof AppView.Type>>
    readonly revokeApp: (me: User, grant: GrantId) => Done<void>
    readonly audit: (me: User) => Done<ReadonlyArray<AuditEntry>>
  }
>()("@effect-oidc/product/SelfService") {
  static readonly layer = Layer.effect(
    SelfService,
    Effect.gen(function* () {
      const auditLog = yield* AuditLog
      const clients = yield* ClientRegistry
      const grants = yield* Grants
      const keys = yield* Passkeys
      const open = yield* Sessions
      const signOuts = yield* SignOut
      const users = yield* Users

      const removePasskey = Effect.fn("SelfService.removePasskey")(function* (
        me: User,
        id: CredentialId,
        seen: Seen,
      ) {
        const own = yield* keys.ofAccount(me.id)
        const removed = own.find((passkey) => passkey.id === id)
        if (own.length <= 1)
          return yield* new Refused({ reason: "add another passkey before removing the last one" })

        yield* keys.remove(me.id, id)
        yield* auditLog.append({ _tag: "PasskeyRemoved", name: removed?.name ?? id }, me.id, seen)
      }, answering)

      const sessions = Effect.fn("SelfService.sessions")(function* ({ session, user }: Person) {
        const all = yield* open.ofAccount(user.id)

        return all.map(({ expiresAt, id, signIn }) => ({
          id,
          signedInAt: signIn.at,
          expiresAt,
          isThisOne: id === session,
        }))
      }, answering)

      const endSession = Effect.fn("SelfService.endSession")(function* (me: User, id: SessionId) {
        const all = yield* open.ofAccount(me.id)
        const named = all.filter((session) => session.id === id)

        yield* Effect.forEach(named, open.end, { discard: true })
      }, answering)

      const signOutEverywhere = Effect.fn("SelfService.signOutEverywhere")(function* (
        me: User,
        seen: Seen,
      ) {
        yield* signOuts.everywhere(me.id)
        yield* auditLog.append({ _tag: "SignedOutEverywhere" }, me.id, seen)
      }, answering)

      const appOf = Effect.fnUntraced(function* (grant: Grant) {
        const client = yield* clients.find(grant.client)

        return {
          grant: grant.id,
          client: grant.client,
          name: Option.match(client, { onNone: () => grant.client, onSome: ({ name }) => name }),
          since: grant.issuedAt,
        }
      })

      const apps = Effect.fn("SelfService.apps")(function* (me: User) {
        const given = yield* grants.ofAccount(me.id)

        return yield* Effect.forEach(
          given.filter(({ status }) => status === "Active"),
          appOf,
        )
      }, answering)

      const revokeApp = Effect.fn("SelfService.revokeApp")(function* (me: User, grant: GrantId) {
        const given = yield* grants.ofAccount(me.id)
        if (!given.some(({ id }) => id === grant))
          return yield* new Refused({ reason: "this is not yours" })

        yield* grants.revoke(grant)
      }, answering)

      return SelfService.of({
        rename: (me, names) => answering(users.update(me.id, { ...me, ...names })),
        passkeys: (me) => answering(keys.ofAccount(me.id)),
        renamePasskey: (me, id, name) => answering(keys.rename(me.id, id, name)),
        removePasskey,
        sessions,
        endSession,
        signOutEverywhere,
        apps,
        revokeApp,
        audit: (me) => answering(auditLog.ofAccount(me.id)),
      })
    }),
  )
}
