import { Passkeys } from "@effect-oidc/webauthn/Passkeys"
import { Duration, Effect, FileSystem, Layer, Option, Redacted } from "effect"
import { ApiKeyName, ApiKeys } from "../account/ApiKeys.ts"
import { OneTimeLinks } from "../links/OneTimeLinks.ts"
import type { User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { Settings } from "./Settings.ts"

const LINK_LIFETIME = Duration.days(1)

const OWNER_ONLY = 0o600

const ADMIN_TOKEN = ApiKeyName.make("admin-token")

const isWorkingAdmin = ({ admin, disabled }: User): boolean => admin && !disabled

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { adminName, dataDirectory, issuer } = yield* Settings
    const files = yield* FileSystem.FileSystem
    const keys = yield* ApiKeys
    const links = yield* OneTimeLinks
    const passkeys = yield* Passkeys
    const users = yield* Users

    const writePrivately = (name: string, text: string) =>
      files.writeFileString(`${dataDirectory}/${name}`, `${text}\n`, { mode: OWNER_ONLY })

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
      yield* writePrivately("setup-link", `${issuer}/link/${token}`)
      yield* Effect.logInfo(`open the link in ${dataDirectory}/setup-link to set up the admin`)
    })

    const writeAdminToken = Effect.fnUntraced(function* (admin: User) {
      const token = yield* keys.make(admin.id, ADMIN_TOKEN, Option.none())
      yield* writePrivately("admin-token", Redacted.value(token))
      yield* Effect.logInfo(`move the token in ${dataDirectory}/admin-token to a secrets store`)
    })

    const everyone = yield* users.list
    const admins = everyone.length === 0 ? [yield* firstAdmin] : everyone.filter(isWorkingAdmin)
    const locked = yield* Effect.filter(admins, hasNoPasskey)
    const [waiting] = locked
    if (waiting !== undefined && locked.length === admins.length) yield* writeLink(waiting)

    const hasToken = yield* keys.isNamed(ADMIN_TOKEN)
    const [first] = admins
    if (first !== undefined && !hasToken) yield* writeAdminToken(first)
  }),
)
