import { Passkeys } from "@effect-oidc/webauthn/Passkeys"
import { Duration, Effect, FileSystem, Layer } from "effect"
import { OneTimeLinks } from "../links/OneTimeLinks.ts"
import type { User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { Settings } from "./Settings.ts"

const LINK_LIFETIME = Duration.days(1)

const OWNER_ONLY = 0o600

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { adminName, dataDirectory, issuer } = yield* Settings
    const files = yield* FileSystem.FileSystem
    const links = yield* OneTimeLinks
    const passkeys = yield* Passkeys
    const users = yield* Users
    const path = `${dataDirectory}/setup-link`

    const firstAdmin = users.create({
      username: adminName,
      emailVerified: false,
      firstName: "",
      lastName: "",
      admin: true,
      disabled: false,
      groups: [],
      claims: {},
    })

    const hasNoPasskey = (user: User) =>
      Effect.map(passkeys.ofAccount(user.id), (own) => own.length === 0)

    const writeLink = Effect.fnUntraced(function* (admin: User) {
      const token = yield* links.make(admin.id, "setup", LINK_LIFETIME)
      yield* files.writeFileString(path, `${issuer}/link/${token}\n`, { mode: OWNER_ONLY })
      yield* Effect.logInfo(`open the link in ${path} to set up ${admin.username}`)
    })

    const everyone = yield* users.list
    const admins = everyone.filter(({ admin }) => admin)
    const known = everyone.length === 0 ? [yield* firstAdmin] : admins
    const locked = yield* Effect.filter(known, hasNoPasskey)
    const [waiting] = locked
    if (waiting !== undefined && locked.length === known.length) yield* writeLink(waiting)
  }),
)
