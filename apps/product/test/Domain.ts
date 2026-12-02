import { Endings } from "@effect-oidc/provider/account/Endings"
import { Records, RecordsError } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { BunCrypto } from "@effect/platform-bun"
import { CredentialId } from "@effect-oidc/webauthn/Ids"
import type { AccountId } from "@effect-oidc/provider/identifier/Ids"
import type { Passkey } from "@effect-oidc/passkeys/Passkeys"
import { Context, DateTime, Effect, Layer, Ref } from "effect"
import { AuditLog } from "../src/audit/AuditLog.ts"
import { Groups } from "../src/groups/Groups.ts"
import { OneTimeLinks } from "../src/links/OneTimeLinks.ts"
import * as Accounts from "../src/users/Accounts.ts"
import { Pictures } from "../src/users/Pictures.ts"
import { Email, Username, type Profile } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"

export class Down extends Context.Service<Down, Ref.Ref<boolean>>()(
  "@effect-oidc/product/test/Down",
) {
  static readonly layer = Layer.effect(Down, Ref.make(false))
}

const broken = new RecordsError({ operation: "any", cause: "down" })

const Breakable = Layer.effect(
  Records,
  Effect.gen(function* () {
    const real = yield* Records
    const down = yield* Down
    const guard = <A>(effect: Effect.Effect<A, RecordsError>) =>
      Effect.flatMap(Ref.get(down), (isDown) => (isDown ? Effect.fail(broken) : effect))

    return Records.of({
      ...real,
      insert: (record) => guard(real.insert(record)),
      find: (address) => guard(real.find(address)),
      tagged: (table, tag) => guard(real.tagged(table, tag)),
      remove: (address) => guard(real.remove(address)),
    })
  }),
).pipe(Layer.provide(Records.layerMemory))

const NoPictures = Layer.mock(Pictures, { addressFor: () => Effect.succeedNone })

export const layer = Accounts.layer.pipe(
  Layer.provide(NoPictures),
  Layer.provideMerge(
    Layer.mergeAll(Groups.layer, OneTimeLinks.layer, AuditLog.layer, Endings.layer).pipe(
      Layer.provideMerge(Users.layer),
    ),
  ),
  Layer.provideMerge(Secrets.layer),
  Layer.provideMerge(Breakable),
  Layer.provideMerge(Down.layer),
  Layer.provideMerge(BunCrypto.layer),
)

export const whileDown = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.flatMap(Down, (down) =>
    Effect.acquireUseRelease(
      Ref.set(down, true),
      () => effect,
      () => Ref.set(down, false),
    ),
  )

export const passkeyOf = (account: AccountId, id: string): Passkey => ({
  id: CredentialId.make(id),
  account,
  name: id,
  key: {
    algorithm: "EdDSA",
    jwk: { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
  },
  signCount: 0,
  backedUp: false,
  createdAt: DateTime.makeUnsafe(0),
})

export const profile = (name: string, changes: Partial<Profile> = {}): Profile => ({
  username: Username.make(name),
  email: Email.make(`${name}@example.com`),
  emailVerified: true,
  firstName: "Ada",
  lastName: "Lovelace",
  admin: false,
  disabled: false,
  groups: [],
  claims: {},
  ...changes,
})
