import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import type { Grant } from "@effect-oidc/core/Grant"
import { Grants } from "@effect-oidc/core/Grants"
import { Sessions } from "@effect-oidc/core/Sessions"
import { Passkeys, type Passkey } from "@effect-oidc/webauthn/Passkeys"
import { Effect, Option } from "effect"
import { AuditLog, fromInside } from "../audit/AuditLog.ts"
import { Users } from "../users/Users.ts"
import { AccountRpcs, CurrentPerson, Refused, type PasskeyView } from "./Contract.ts"
import { answering } from "./Answering.ts"

const passkeyView = ({
  backedUp,
  createdAt,
  id,
  lastUsedAt,
  name,
}: Passkey): typeof PasskeyView.Type => ({
  id,
  name,
  createdAt,
  backedUp,
  ...(lastUsedAt === undefined ? {} : { lastUsedAt }),
})

export const layer = AccountRpcs.toLayer(
  Effect.gen(function* () {
    const audit = yield* AuditLog
    const clients = yield* ClientRegistry
    const grants = yield* Grants
    const passkeys = yield* Passkeys
    const sessions = yield* Sessions
    const users = yield* Users

    const myId = Effect.map(CurrentPerson, ({ user }) => user.id)

    const nameOf = Effect.fnUntraced(function* (grant: Grant) {
      const client = yield* clients.find(grant.client)

      return Option.match(client, { onNone: () => grant.client, onSome: ({ name }) => name })
    })

    const appOf = Effect.fnUntraced(function* (grant: Grant) {
      return {
        grant: grant.id,
        client: grant.client,
        name: yield* nameOf(grant),
        since: grant.issuedAt,
      }
    })

    const ownGrants = Effect.flatMap(myId, grants.ofAccount)

    return AccountRpcs.of({
      "me.get": () => Effect.map(CurrentPerson, ({ user }) => user),
      "me.rename": Effect.fn("me.rename")(function* (names) {
        const { user } = yield* CurrentPerson

        return yield* users.update(user.id, { ...user, ...names })
      }, answering),
      "me.passkeys": () =>
        Effect.flatMap(myId, passkeys.ofAccount).pipe(
          Effect.map((own) => own.map(passkeyView)),
          answering,
        ),
      "me.renamePasskey": ({ id, name }) =>
        answering(Effect.flatMap(myId, (account) => passkeys.rename(account, id, name))),
      "me.removePasskey": Effect.fn("me.removePasskey")(function* ({ id }) {
        const account = yield* myId
        const own = yield* passkeys.ofAccount(account)
        const removed = own.find((passkey) => passkey.id === id)
        if (own.length <= 1)
          return yield* new Refused({ reason: "add another passkey before removing the last one" })

        yield* passkeys.remove(account, id)
        yield* audit.append(
          { _tag: "PasskeyRemoved", name: removed?.name ?? id },
          account,
          fromInside,
        )
      }, answering),
      "me.sessions": Effect.fn("me.sessions")(function* () {
        const { session, user } = yield* CurrentPerson
        const open = yield* sessions.ofAccount(user.id)

        return open.map(({ expiresAt, id, signIn }) => ({
          id,
          signedInAt: signIn.at,
          expiresAt,
          isThisOne: id === session,
        }))
      }, answering),
      "me.endSession": Effect.fn("me.endSession")(function* ({ id }) {
        const open = yield* Effect.flatMap(myId, sessions.ofAccount)

        yield* Effect.forEach(
          open.filter((session) => session.id === id),
          sessions.end,
          { discard: true },
        )
      }, answering),
      "me.apps": Effect.fn("me.apps")(function* () {
        const given = yield* ownGrants

        return yield* Effect.forEach(
          given.filter(({ status }) => status === "Active"),
          appOf,
        )
      }, answering),
      "me.revokeApp": Effect.fn("me.revokeApp")(function* ({ grant }) {
        const given = yield* ownGrants
        if (!given.some(({ id }) => id === grant))
          return yield* new Refused({ reason: "this is not yours" })

        yield* grants.revoke(grant)
      }, answering),
      "me.audit": () => answering(Effect.flatMap(myId, audit.ofAccount)),
    })
  }),
)
