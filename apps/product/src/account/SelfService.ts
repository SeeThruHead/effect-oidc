import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import type { Grant } from "@effect-oidc/provider/grant/Grant"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import type { GrantId, SessionId } from "@effect-oidc/provider/identifier/Ids"
import type { Frames } from "@effect-oidc/provider/logout/Logout"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import type { CredentialId } from "@effect-oidc/webauthn/Ids"
import { Passkeys, type Passkey } from "@effect-oidc/passkeys/Passkeys"
import { Context, Duration, Effect, Layer, Option, type Redacted } from "effect"
import { answering } from "../api/Answering.ts"
import {
  Refused,
  type ApiKeyView,
  type AppView,
  type SessionView,
  type Unavailable,
} from "../api/Contract.ts"
import { mayUse } from "../access/ClientAccess.ts"
import { Clients } from "../clients/Clients.ts"
import { SignOut } from "../access/SignOut.ts"
import { AuditEvent, AuditLog, type AuditEntry, type Seen } from "../audit/AuditLog.ts"
import type { User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { ApiKeys, type ApiKey, type ApiKeyId, type ApiKeyName } from "./ApiKeys.ts"

const apiKeyView = ({ createdAt, expiresAt, id, name }: ApiKey): typeof ApiKeyView.Type => ({
  id,
  name,
  createdAt,
  ...(expiresAt === undefined ? {} : { expiresAt }),
})

export type Person = { readonly user: User; readonly session: Option.Option<SessionId> }

export type NewKey = { readonly name: ApiKeyName; readonly days?: number }

type Done<A> = Effect.Effect<A, Refused | Unavailable>

type Names = Pick<User, "firstName" | "lastName">

export type Launchable = { readonly name: string; readonly address: string }

export class SelfService extends Context.Service<
  SelfService,
  {
    readonly rename: (me: User, names: Names) => Done<User>
    readonly passkeys: (me: User) => Done<ReadonlyArray<Passkey>>
    readonly renamePasskey: (me: User, id: CredentialId, name: string) => Done<void>
    readonly removePasskey: (me: Person, id: CredentialId, seen: Seen) => Done<void>
    readonly sessions: (me: Person) => Done<ReadonlyArray<typeof SessionView.Type>>
    readonly endSession: (me: User, id: SessionId) => Done<void>
    readonly signOutEverywhere: (me: User, seen: Seen) => Done<Frames>
    readonly apps: (me: User) => Done<ReadonlyArray<typeof AppView.Type>>
    readonly launchable: (me: User) => Done<ReadonlyArray<Launchable>>
    readonly revokeApp: (me: User, grant: GrantId) => Done<void>
    readonly keys: (me: User) => Done<ReadonlyArray<typeof ApiKeyView.Type>>
    readonly createKey: (me: User, key: NewKey, seen: Seen) => Done<Redacted.Redacted>
    readonly removeKey: (me: User, id: ApiKeyId, seen: Seen) => Done<void>
    readonly audit: (me: User) => Done<ReadonlyArray<AuditEntry>>
  }
>()("@effect-oidc/product/SelfService") {
  static readonly layer = Layer.effect(
    SelfService,
    Effect.gen(function* () {
      const apiKeys = yield* ApiKeys
      const auditLog = yield* AuditLog
      const clients = yield* ClientRegistry
      const known = yield* Clients
      const grants = yield* Grants
      const keys = yield* Passkeys
      const open = yield* Sessions
      const signOuts = yield* SignOut
      const users = yield* Users

      const removePasskey = Effect.fn("SelfService.removePasskey")(function* (
        { session, user: me }: Person,
        id: CredentialId,
        seen: Seen,
      ) {
        const own = yield* keys.ofAccount(me.id)
        const removed = own.find((passkey) => passkey.id === id)
        if (own.length <= 1)
          return yield* new Refused({ reason: "add another passkey before removing the last one" })

        yield* keys.remove(me.id, id)
        yield* signOuts.changedCredentials(me.id, session)
        yield* auditLog.append(
          AuditEvent.cases.PasskeyRemoved.make({ name: removed?.name ?? id }),
          me.id,
          seen,
        )
      }, answering)

      const sessions = Effect.fn("SelfService.sessions")(function* ({ session, user }: Person) {
        const all = yield* open.ofAccount(user.id)

        return all.map(({ expiresAt, id, signIn }) => ({
          id,
          signedInAt: signIn.at,
          expiresAt,
          isThisOne: Option.contains(session, id),
        }))
      }, answering)

      const endSession = Effect.fn("SelfService.endSession")(function* (me: User, id: SessionId) {
        const all = yield* open.ofAccount(me.id)
        const named = all.filter((session) => session.id === id)

        yield* Effect.forEach(named, signOuts.session, { discard: true })
      }, answering)

      const signOutEverywhere = Effect.fn("SelfService.signOutEverywhere")(function* (
        me: User,
        seen: Seen,
      ) {
        const frames = yield* signOuts.everywhere(me.id)
        yield* auditLog.append(AuditEvent.cases.SignedOutEverywhere.make({}), me.id, seen)

        return frames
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

      const launchable = Effect.fn("SelfService.launchable")(function* (me: User) {
        const all = yield* known.list
        const mine = yield* Effect.filter(all, ({ id }) =>
          Effect.map(
            clients.find(id),
            Option.exists((client) => mayUse(client, me)),
          ),
        )

        return mine.flatMap(({ settings: { launchUri, name } }): ReadonlyArray<Launchable> =>
          launchUri === undefined ? [] : [{ name, address: launchUri }],
        )
      }, answering)

      const revokeApp = Effect.fn("SelfService.revokeApp")(function* (me: User, grant: GrantId) {
        const given = yield* grants.ofAccount(me.id)
        if (!given.some(({ id }) => id === grant))
          return yield* new Refused({ reason: "this is not yours" })

        yield* grants.revoke(grant)
      }, answering)

      const createKey = Effect.fn("SelfService.createKey")(function* (
        me: User,
        { days, name }: NewKey,
        seen: Seen,
      ) {
        const lifetime = Option.map(Option.fromUndefinedOr(days), Duration.days)
        const key = yield* apiKeys.make(me.id, name, lifetime)
        yield* auditLog.append(AuditEvent.cases.ApiKeyMade.make({ name }), me.id, seen)

        return key
      }, answering)

      const removeKey = Effect.fn("SelfService.removeKey")(function* (
        me: User,
        id: ApiKeyId,
        seen: Seen,
      ) {
        const own = yield* apiKeys.ofAccount(me.id)
        const named = own.find((key) => key.id === id)
        if (named === undefined) return yield* new Refused({ reason: "this is not yours" })

        yield* apiKeys.remove(me.id, id)
        yield* auditLog.append(
          AuditEvent.cases.ApiKeyRemoved.make({ name: named.name }),
          me.id,
          seen,
        )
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
        launchable,
        revokeApp,
        keys: (me) => answering(Effect.map(apiKeys.ofAccount(me.id), (own) => own.map(apiKeyView))),
        createKey,
        removeKey,
        audit: (me) => answering(auditLog.ofAccount(me.id)),
      })
    }),
  )
}
