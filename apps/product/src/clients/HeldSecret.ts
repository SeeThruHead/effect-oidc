import { isConfidentialClient, type Client } from "@effect-oidc/provider/client/Client"
import { SecretHash } from "@effect-oidc/provider/identifier/Ids"
import { Effect, Option, Redacted, Schema } from "effect"

export const BcryptHash = Schema.String.check(
  Schema.isPattern(/^\$2[aby]\$(?:0[4-9]|1[0-4])\$[./A-Za-z0-9]{53}$/),
).pipe(Schema.brand("BcryptHash"))
export type BcryptHash = typeof BcryptHash.Type

export const HeldSecret = Schema.TaggedUnion({
  Sha256: { hash: SecretHash },
  Bcrypt: { hash: BcryptHash },
})
export type HeldSecret = typeof HeldSecret.Type

const decodeBcrypt = Schema.decodeUnknownOption(
  Schema.Struct({ bcrypt_secrets: Schema.Array(BcryptHash) }),
)

const bcryptOf = (client: Client): ReadonlyArray<BcryptHash> =>
  Option.match(decodeBcrypt(client.metadata), {
    onNone: () => [],
    onSome: ({ bcrypt_secrets }) => bcrypt_secrets,
  })

const sha256Of = ({ authentication }: Client): ReadonlyArray<SecretHash> =>
  isConfidentialClient(authentication) ? authentication.secrets : []

export const heldBy = (client: Client): ReadonlyArray<HeldSecret> => [
  ...sha256Of(client).map((hash) => HeldSecret.cases.Sha256.make({ hash })),
  ...bcryptOf(client).map((hash) => HeldSecret.cases.Bcrypt.make({ hash })),
]

export const sha256In = (held: ReadonlyArray<HeldSecret>): ReadonlyArray<SecretHash> =>
  held.filter(HeldSecret.isAnyOf(["Sha256"])).map(({ hash }) => hash)

export const bcryptIn = (held: ReadonlyArray<HeldSecret>): ReadonlyArray<BcryptHash> =>
  held.filter(HeldSecret.isAnyOf(["Bcrypt"])).map(({ hash }) => hash)

class BcryptFailed extends Schema.TaggedError<BcryptFailed, { readonly brand: unique symbol }>()(
  "BcryptFailed",
  { cause: Schema.Defect() },
) {}

const matches = (secret: Redacted.Redacted) => (hash: BcryptHash) =>
  Effect.tryPromise({
    try: () => Bun.password.verify(Redacted.value(secret), hash, "bcrypt"),
    catch: (cause) => new BcryptFailed({ cause }),
  }).pipe(Effect.orElseSucceed(() => false))

export const isBcryptSecret = (client: Client, secret: Redacted.Redacted) =>
  Effect.findFirst(bcryptOf(client), matches(secret)).pipe(
    Effect.map(Option.isSome),
    Effect.withSpan("HeldSecret.isBcryptSecret"),
  )
