import { SqliteClient } from "@effect/sql-sqlite-bun"
import { Context, Effect, Layer, Schema, SchemaGetter } from "effect"
import { SqlClient } from "effect/sql"

export class PocketIdUnreadable extends Schema.TaggedError<
  PocketIdUnreadable,
  { readonly brand: unique symbol }
>()("PocketIdUnreadable", { table: Schema.String, cause: Schema.Defect() }) {
  override get message() {
    return `the Pocket ID table ${this.table} could not be read: ${String(this.cause)}`
  }
}

const Flag = Schema.Literals([0, 1]).pipe(
  Schema.decodeTo(Schema.Boolean, {
    decode: SchemaGetter.transform((bit) => bit === 1),
    encode: SchemaGetter.transform((flag) => (flag ? 1 : 0)),
  }),
)

const Text = Schema.Uint8Array.pipe(
  Schema.decodeTo(Schema.String, {
    decode: SchemaGetter.transform((bytes) => new TextDecoder().decode(bytes)),
    encode: SchemaGetter.transform((text) => new TextEncoder().encode(text)),
  }),
)

const json = <S extends Schema.Constraint>(schema: S) =>
  Schema.Union([Schema.String, Text]).pipe(Schema.decodeTo(Schema.fromJsonString(schema)))

const Addresses = Schema.NullOr(json(Schema.NullOr(Schema.Array(Schema.String))))

const StoredSecret = Schema.Struct({
  alg: Schema.String,
  hash: Schema.String,
  expiresAt: Schema.optionalKey(Schema.NullOr(Schema.DateTimeUtcFromString)),
})
export type StoredSecret = typeof StoredSecret.Type

const StoredIdentity = Schema.Struct({
  issuer: Schema.String,
  subject: Schema.optionalKey(Schema.String),
  audience: Schema.optionalKey(Schema.String),
  jwks: Schema.optionalKey(Schema.String),
  publicKeys: Schema.optionalKey(Schema.Array(Schema.Json)),
  replayProtection: Schema.optionalKey(Schema.Boolean),
})
export type StoredIdentity = typeof StoredIdentity.Type

const Credentials = Schema.Struct({
  secrets: Schema.optionalKey(Schema.NullOr(Schema.Array(StoredSecret))),
  federatedIdentities: Schema.optionalKey(Schema.NullOr(Schema.Array(StoredIdentity))),
})

export const PocketUser = Schema.Struct({
  id: Schema.String,
  username: Schema.String,
  email: Schema.NullOr(Schema.String),
  email_verified: Schema.optionalKey(Flag),
  first_name: Schema.String,
  last_name: Schema.String,
  is_admin: Flag,
  disabled: Flag,
})
export type PocketUser = typeof PocketUser.Type

export const PocketGroup = Schema.Struct({ id: Schema.String, name: Schema.String })
export type PocketGroup = typeof PocketGroup.Type

const Membership = Schema.Struct({ user_id: Schema.String, user_group_id: Schema.String })

const CustomClaim = Schema.Struct({
  key: Schema.String,
  value: Schema.String,
  user_id: Schema.NullOr(Schema.String),
  user_group_id: Schema.NullOr(Schema.String),
})
export type CustomClaim = typeof CustomClaim.Type

export const PocketPasskey = Schema.Struct({
  name: Schema.String,
  credential_id: Schema.Uint8Array,
  public_key: Schema.Uint8Array,
  user_id: Schema.NullOr(Schema.String),
  created_at: Schema.Int,
  backup_state: Flag,
})
export type PocketPasskey = typeof PocketPasskey.Type

export const PocketClient = Schema.Struct({
  id: Schema.String,
  name: Schema.NullOr(Schema.String),
  callback_urls: Addresses,
  logout_callback_urls: Addresses,
  backchannel_logout_url: Schema.optionalKey(Schema.String),
  launch_url: Schema.optionalKey(Schema.NullOr(Schema.String)),
  image_type: Schema.optionalKey(Schema.NullOr(Schema.String)),
  dark_image_type: Schema.optionalKey(Schema.NullOr(Schema.String)),
  is_public: Flag,
  pkce_enabled: Flag,
  skip_consent: Schema.optionalKey(Flag),
  disabled: Schema.optionalKey(Flag),
  client_type: Schema.optionalKey(Schema.String),
  is_group_restricted: Schema.optionalKey(Flag),
  requires_reauthentication: Schema.optionalKey(Flag),
  requires_pushed_authorization_requests: Schema.optionalKey(Flag),
  credentials: Schema.optionalKey(Schema.NullOr(json(Credentials))),
  secret: Schema.optionalKey(Schema.NullOr(Schema.String)),
})
export type PocketClient = typeof PocketClient.Type

const AllowedGroup = Schema.Struct({
  oidc_client_id: Schema.String,
  user_group_id: Schema.String,
})

const decodeUsers = Schema.decodeUnknownEffect(Schema.Array(PocketUser))
const decodeGroups = Schema.decodeUnknownEffect(Schema.Array(PocketGroup))
const decodeMemberships = Schema.decodeUnknownEffect(Schema.Array(Membership))
const decodeClaims = Schema.decodeUnknownEffect(Schema.Array(CustomClaim))
const decodePasskeys = Schema.decodeUnknownEffect(Schema.Array(PocketPasskey))
const decodeClients = Schema.decodeUnknownEffect(Schema.Array(PocketClient))
const decodeAllowed = Schema.decodeUnknownEffect(Schema.Array(AllowedGroup))

export type Contents = {
  readonly users: ReadonlyArray<PocketUser>
  readonly groups: ReadonlyArray<PocketGroup>
  readonly memberships: ReadonlyArray<typeof Membership.Type>
  readonly claims: ReadonlyArray<CustomClaim>
  readonly passkeys: ReadonlyArray<PocketPasskey>
  readonly clients: ReadonlyArray<PocketClient>
  readonly allowedGroups: ReadonlyArray<typeof AllowedGroup.Type>
}

export class PocketIdDatabase extends Context.Service<
  PocketIdDatabase,
  { readonly contents: Effect.Effect<Contents, PocketIdUnreadable> }
>()("@effect-oidc/product/PocketIdDatabase") {
  static readonly layer = (filename: string) =>
    Layer.effect(
      PocketIdDatabase,
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient

        const rows = <A, E>(table: string, decode: (rows: unknown) => Effect.Effect<A, E>) =>
          sql`SELECT * FROM ${sql(table)}`.pipe(
            Effect.flatMap(decode),
            Effect.mapError((cause) => new PocketIdUnreadable({ table, cause })),
          )

        return PocketIdDatabase.of({
          contents: Effect.all({
            users: rows("users", decodeUsers),
            groups: rows("user_groups", decodeGroups),
            memberships: rows("user_groups_users", decodeMemberships),
            claims: rows("custom_claims", decodeClaims),
            passkeys: rows("webauthn_credentials", decodePasskeys),
            clients: rows("oidc_clients", decodeClients),
            allowedGroups: rows("oidc_clients_allowed_user_groups", decodeAllowed),
          }),
        })
      }),
    ).pipe(
      Layer.provide(
        SqliteClient.layer({ filename, readonly: true, create: false, disableWAL: true }),
      ),
    )
}
