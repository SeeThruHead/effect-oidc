import type { Passkey } from "@effect-oidc/passkeys/Passkeys"
import { Effect, Option } from "effect"
import { SelfService } from "../account/SelfService.ts"
import { fromInside } from "../audit/AuditLog.ts"
import { AccountRpcs, CurrentPerson, Refused, type PasskeyView } from "./Contract.ts"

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

const me = Effect.map(CurrentPerson, ({ user }) => user)

const holdingKey = Effect.gen(function* () {
  const { session, user } = yield* CurrentPerson
  if (Option.isSome(session))
    return yield* new Refused({ reason: "make keys on your account page" })

  return user
})

export const layer = AccountRpcs.toLayer(
  Effect.map(SelfService, (self) =>
    AccountRpcs.of({
      "me.get": () => me,
      "me.rename": (names) => Effect.flatMap(me, (user) => self.rename(user, names)),
      "me.passkeys": () =>
        Effect.flatMap(me, self.passkeys).pipe(Effect.map((own) => own.map(passkeyView))),
      "me.renamePasskey": ({ id, name }) =>
        Effect.flatMap(me, (user) => self.renamePasskey(user, id, name)),
      "me.removePasskey": ({ id }) =>
        Effect.flatMap(CurrentPerson, (person) => self.removePasskey(person, id, fromInside)),
      "me.sessions": () => Effect.flatMap(CurrentPerson, self.sessions),
      "me.endSession": ({ id }) => Effect.flatMap(me, (user) => self.endSession(user, id)),
      "me.apps": () => Effect.flatMap(me, self.apps),
      "me.revokeApp": ({ grant }) => Effect.flatMap(me, (user) => self.revokeApp(user, grant)),
      "me.keys": () => Effect.flatMap(me, self.keys),
      "me.createKey": (key) =>
        Effect.flatMap(holdingKey, (user) => self.createKey(user, key, fromInside)),
      "me.removeKey": ({ id }) =>
        Effect.flatMap(me, (user) => self.removeKey(user, id, fromInside)),
      "me.audit": () => Effect.flatMap(me, self.audit),
    }),
  ),
)
