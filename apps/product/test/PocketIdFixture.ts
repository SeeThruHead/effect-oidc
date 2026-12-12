import { SqliteClient } from "@effect/sql-sqlite-bun"
import { Digest } from "effect/crypto"
import { Effect, FileSystem, Layer, type Schema } from "effect"
import { Hex } from "effect/encoding"
import { SqlClient } from "effect/sql"
import { PocketIdDatabase } from "../src/pocketid/PocketIdDatabase.ts"

export const ids = {
  ada: "98d30eb4-0000-4365-8527-90c2f4cfef70",
  grace: "98d30eb4-0000-4365-8527-90c2f4cfef71",
  odd: "98d30eb4-0000-4365-8527-90c2f4cfef72",
}

const tables = [
  `CREATE TABLE users (id TEXT NOT NULL PRIMARY KEY, created_at DATETIME, username TEXT NOT NULL,
   email TEXT, first_name TEXT NOT NULL, last_name TEXT NOT NULL, is_admin BOOLEAN NOT NULL,
   disabled BOOLEAN NOT NULL, email_verified BOOLEAN NOT NULL)`,
  `CREATE TABLE user_groups (id TEXT NOT NULL PRIMARY KEY, created_at DATETIME,
   friendly_name TEXT NOT NULL, name TEXT NOT NULL UNIQUE)`,
  `CREATE TABLE user_groups_users (user_id TEXT NOT NULL, user_group_id TEXT NOT NULL)`,
  `CREATE TABLE custom_claims (id TEXT NOT NULL PRIMARY KEY, key TEXT NOT NULL, value TEXT NOT NULL,
   user_id TEXT, user_group_id TEXT)`,
  `CREATE TABLE webauthn_credentials (id TEXT NOT NULL PRIMARY KEY, created_at DATETIME NOT NULL,
   name TEXT NOT NULL, credential_id BLOB NOT NULL, public_key BLOB NOT NULL, user_id TEXT,
   backup_state BOOLEAN NOT NULL)`,
  `CREATE TABLE oidc_clients (id TEXT NOT NULL PRIMARY KEY, created_at DATETIME NOT NULL, name TEXT,
   callback_urls BLOB, logout_callback_urls BLOB, image_type TEXT,
   dark_image_type TEXT, is_public BOOLEAN,
   pkce_enabled BOOLEAN, credentials BLOB, launch_url TEXT,
   requires_reauthentication BOOLEAN NOT NULL DEFAULT FALSE,
   is_group_restricted BOOLEAN NOT NULL DEFAULT 0,
   requires_pushed_authorization_requests BOOLEAN NOT NULL DEFAULT FALSE,
   skip_consent BOOLEAN NOT NULL DEFAULT FALSE, client_type TEXT NOT NULL DEFAULT 'standard',
   backchannel_logout_url TEXT NOT NULL DEFAULT '', disabled BOOLEAN NOT NULL DEFAULT FALSE)`,
  `CREATE TABLE oidc_clients_allowed_user_groups (user_group_id TEXT NOT NULL,
   oidc_client_id TEXT NOT NULL)`,
]

const publicKey = Uint8Array.from([
  0xa4,
  0x01,
  0x01,
  0x03,
  0x27,
  0x20,
  0x06,
  0x21,
  0x58,
  0x20,
  ...Uint8Array.fromBase64("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="),
])

const bytes = (text: string): Uint8Array => new TextEncoder().encode(text)

const blob = (value: Schema.Json): Uint8Array => bytes(JSON.stringify(value))

export const bcryptSecret = "the-old-bcrypt-secret"

export const shaSecret = "the-sha256-secret"

const fill = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const digest = yield* Digest.Digest
  const hashed = yield* digest.digest(Digest.sha256, bytes(shaSecret))
  const bcrypt = yield* Effect.tryPromise(() =>
    Bun.password.hash(bcryptSecret, { algorithm: "bcrypt", cost: 4 }),
  )
  const sha256 = { id: "1", alg: "sha256", hash: Hex.encode(hashed) }
  const expired = { ...sha256, expiresAt: "1969-01-01T00:00:00Z" }
  const secrets = [
    { id: "0", alg: "bcrypt", hash: bcrypt, createdAt: "2024-01-01T00:00:00Z" },
    { id: "2", alg: "md5", hash: "x" },
  ]

  yield* Effect.forEach(tables, (table) => sql.unsafe(table), { discard: true })
  yield* sql`INSERT INTO users ${sql.insert([
    person(ids.ada, "Ada", 1, "ada@example.com"),
    person(ids.grace, "grace", 0, null),
    person(ids.odd, "not a name", 0, null),
  ])}`
  yield* sql`INSERT INTO user_groups ${sql.insert([
    { id: "g1", created_at: 1, friendly_name: "Crew", name: "crew" },
    { id: "g2", created_at: 1, friendly_name: "Odd", name: "-odd-" },
  ])}`
  yield* sql`INSERT INTO user_groups_users ${sql.insert([
    { user_id: ids.ada, user_group_id: "g1" },
    { user_id: ids.ada, user_group_id: "g2" },
  ])}`
  yield* sql`INSERT INTO custom_claims ${sql.insert([
    { id: "c1", key: "team", value: "engines", user_id: ids.ada, user_group_id: null },
    { id: "c2", key: "level", value: "7", user_id: ids.ada, user_group_id: null },
    { id: "c3", key: "roles", value: `["a"]`, user_id: null, user_group_id: "g1" },
  ])}`
  yield* sql`INSERT INTO webauthn_credentials ${sql.insert([
    credential("Laptop", ids.ada, publicKey),
    credential("", ids.grace, publicKey),
    credential("Broken", ids.ada, Uint8Array.from([0xff])),
    credential("Orphan", ids.odd, publicKey),
  ])}`
  yield* sql`INSERT INTO oidc_clients ${sql.insert([
    app("mixed", {
      callback_urls: blob(["https://mixed.example/cb", "https://mixed.example/*", "http://lan/cb"]),
      credentials: blob({ secrets }),
      image_type: "png",
      launch_url: "https://mixed.example/",
      backchannel_logout_url: "https://mixed.example/out",
    }),
    app("federated", {
      requires_reauthentication: 1,
      requires_pushed_authorization_requests: 1,
      credentials: blob({
        federatedIdentities: [
          { issuer: "https://platform.example/", replayProtection: true },
          {
            issuer: "https://other.example",
            subject: "job",
            audience: "api://us",
            publicKeys: [
              { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
            ],
          },
          { issuer: "http://lan" },
        ],
      }),
    }),
    app("hashed", { credentials: blob({ secrets: [sha256, expired] }), skip_consent: 1 }),
    app("expired", {
      credentials: blob({ secrets: [expired] }),
      dark_image_type: "svg",
      logout_callback_urls: blob(["https://expired.example/*"]),
      backchannel_logout_url: "http://lan/out",
      launch_url: "http://lan/",
    }),
    app("members", { is_group_restricted: 1, is_public: 1 }),
    app("nobody", { is_group_restricted: 1, is_public: 1 }),
    app("disabled", { disabled: 1 }),
    app("document", { client_type: "cimd" }),
    app("nowhere", { callback_urls: blob(["https://nowhere.example/*"]) }),
  ])}`
  yield* sql`INSERT INTO oidc_clients_allowed_user_groups ${sql.insert([
    { user_group_id: "g1", oidc_client_id: "members" },
  ])}`
})

const person = (id: string, username: string, admin: 0 | 1, email: string | null) => ({
  id,
  created_at: 1,
  username,
  email,
  first_name: username,
  last_name: "Example",
  is_admin: admin,
  disabled: 0,
  email_verified: admin,
})

const credential = (name: string, user: string, key: Uint8Array) => ({
  id: name,
  created_at: 1_700_000_000,
  name,
  credential_id: bytes(`credential ${name}`),
  public_key: key,
  user_id: user,
  backup_state: 1,
})

const app = (
  id: string,
  changes: Readonly<Record<string, Uint8Array | number | string | null>> = {},
) => ({
  id,
  created_at: 1,
  name: id,
  callback_urls: blob([`https://${id}.example/cb`]),
  logout_callback_urls: null,
  image_type: null,
  dark_image_type: null,
  is_public: 0,
  pkce_enabled: 0,
  credentials: null,
  launch_url: null,
  requires_reauthentication: 0,
  is_group_restricted: 0,
  requires_pushed_authorization_requests: 0,
  skip_consent: 0,
  client_type: "standard",
  backchannel_logout_url: "",
  disabled: 0,
  ...changes,
})

export const layer = Layer.unwrap(
  Effect.gen(function* () {
    const files = yield* FileSystem.FileSystem
    const directory = yield* files.makeTempDirectoryScoped()
    const filename = `${directory}/pocket-id.db`
    yield* Effect.provide(fill, SqliteClient.layer({ filename, disableWAL: true }))

    return PocketIdDatabase.layer(filename)
  }),
)
