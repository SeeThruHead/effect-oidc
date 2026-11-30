import { Grants } from "@effect-oidc/core/Grants"
import type { AccountId } from "@effect-oidc/core/Ids"
import { Sessions } from "@effect-oidc/core/Sessions"
import { Passkeys } from "@effect-oidc/webauthn/Passkeys"
import { Duration, Effect, Option, Redacted } from "effect"
import { Settings } from "../app/Settings.ts"
import { AuditLog, fromInside, type AuditEvent } from "../audit/AuditLog.ts"
import { Clients } from "../clients/Clients.ts"
import { Groups } from "../groups/Groups.ts"
import { OneTimeLinks } from "../links/OneTimeLinks.ts"
import { claimsOf } from "../users/Accounts.ts"
import { NoSuchUser, Users } from "../users/Users.ts"
import { answering } from "./Answering.ts"
import { AdminRpcs, CurrentPerson, Refused } from "./Contract.ts"

const INVITE_LIFETIME = Duration.days(2)

export const layer = AdminRpcs.toLayer(
  Effect.gen(function* () {
    const { issuer } = yield* Settings
    const audit = yield* AuditLog
    const clients = yield* Clients
    const grants = yield* Grants
    const groups = yield* Groups
    const links = yield* OneTimeLinks
    const passkeys = yield* Passkeys
    const sessions = yield* Sessions
    const users = yield* Users

    const record = (event: AuditEvent, account: AccountId) =>
      audit.append(event, account, fromInside)

    const changed = Effect.fnUntraced(function* (account: AccountId) {
      const { user } = yield* CurrentPerson

      yield* record({ _tag: "AccountChanged", by: user.id }, account)
    })

    const existing = Effect.fnUntraced(function* (id: AccountId) {
      const found = yield* users.find(id)
      if (Option.isNone(found)) return yield* new NoSuchUser()

      return found.value
    })

    const signOut = Effect.fnUntraced(function* (id: AccountId) {
      const open = yield* sessions.ofAccount(id)
      const given = yield* grants.ofAccount(id)
      yield* Effect.forEach(open, sessions.end, { discard: true })
      yield* Effect.forEach(given, (grant) => grants.revoke(grant.id), { discard: true })
    })

    const keepsAnAdmin = Effect.fnUntraced(function* (leaving: AccountId) {
      const everyone = yield* users.list
      const others = everyone.filter(
        ({ admin, disabled, id }) => admin && !disabled && id !== leaving,
      )
      if (others.length === 0)
        return yield* new Refused({ reason: "somebody has to stay an admin" })
    })

    return AdminRpcs.of({
      "users.list": () => answering(users.list),
      "users.create": Effect.fn("users.create")(function* ({ profile }) {
        const user = yield* users.create(profile)
        yield* changed(user.id)

        return user
      }, answering),
      "users.update": Effect.fn("users.update")(function* ({ id, profile }) {
        if (!profile.admin || profile.disabled) yield* keepsAnAdmin(id)
        const user = yield* users.update(id, profile)
        if (profile.disabled) yield* signOut(id)
        yield* changed(id)

        return user
      }, answering),
      "users.remove": Effect.fn("users.remove")(function* ({ id }) {
        yield* keepsAnAdmin(id)
        yield* signOut(id)
        const own = yield* passkeys.ofAccount(id)
        yield* Effect.forEach(own, (passkey) => passkeys.remove(id, passkey.id), {
          discard: true,
        })
        yield* users.remove(id)
        yield* changed(id)
      }, answering),
      "users.link": Effect.fn("users.link")(function* ({ id }) {
        const user = yield* existing(id)
        const token = yield* links.make(user.id, "invite", INVITE_LIFETIME)
        yield* record({ _tag: "LinkMade", purpose: "invite" }, user.id)

        return Redacted.make(`${issuer}/link/${token}`)
      }, answering),
      "users.signOut": Effect.fn("users.signOut")(function* ({ id }) {
        yield* signOut(id)
        yield* record({ _tag: "SignedOutEverywhere" }, id)
      }, answering),
      "users.previewClaims": Effect.fn("users.previewClaims")(function* ({ id }) {
        const user = yield* existing(id)
        const own = yield* groups.among(user.groups)

        return claimsOf(user, own)
      }, answering),
      "groups.list": () => answering(groups.list),
      "groups.create": ({ claims, name }) => answering(groups.create(name, claims)),
      "groups.update": ({ group }) => answering(groups.update(group)),
      "groups.remove": ({ id }) => answering(groups.remove(id)),
      "clients.list": () => answering(clients.list),
      "clients.create": ({ settings }) =>
        clients.create(settings).pipe(
          Effect.map(({ secret, view }) => ({ client: view, secret })),
          answering,
        ),
      "clients.update": ({ id, settings }) => answering(clients.update(id, settings)),
      "clients.newSecret": ({ id }) =>
        clients.newSecret(id).pipe(
          Effect.map(({ secret, view }) => ({ client: view, secret })),
          answering,
        ),
      "clients.dropOldSecrets": ({ id }) => answering(clients.dropOldSecrets(id)),
      "clients.remove": ({ id }) => answering(clients.remove(id)),
      "audit.list": () => answering(audit.all),
    })
  }),
)
