import * as SqlBackup from "@effect-oidc/provider/sql/SqlBackup"
import { Array, Effect, FileSystem } from "effect"

const ONLY_OWNER = 0o600

export const keptTables: ReadonlyArray<string> = [
  "api-keys",
  "apis",
  "audit",
  "clients",
  "consents",
  "directory-groups",
  "directory-people",
  "groups",
  "pairwise-sectors",
  "passkeys",
  "passwords",
  "pictures",
  "registrations",
  "scim-targets",
  "signing-keys",
  "user-names",
  "users",
]

export const passingTables: ReadonlyArray<string> = [
  "access-tokens",
  "ciba-approvals",
  "ciba-outbox",
  "ciba-pushes",
  "ciba-requests",
  "client-assertions",
  "code-setups",
  "codes",
  "device-user-codes",
  "devices",
  "dpop-nonces",
  "dpop-proofs",
  "endings",
  "federated-tokens",
  "grants",
  "held-sign-ins",
  "interaction-steps",
  "interactions",
  "logouts",
  "mail-lookups",
  "mail-outbox",
  "mail-sent",
  "notice-outbox",
  "one-time-links",
  "passkey-challenges",
  "pushed-requests",
  "refresh-tokens",
  "sessions",
  "sign-up-links",
  "tries",
]

const checkTables = Effect.gen(function* () {
  const present = yield* SqlBackup.tables()
  const unknown = Array.difference(present, [...keptTables, ...passingTables])
  if (unknown.length > 0)
    return yield* new SqlBackup.BackupRefused({
      reason: `nothing says whether to keep ${unknown.join(", ")}`,
    })
})

export const backUp = Effect.fn("Backup.backUp")(function* (file: string) {
  const files = yield* FileSystem.FileSystem
  yield* checkTables
  const records = yield* SqlBackup.dump(keptTables)
  const text = yield* SqlBackup.toText(records)
  yield* files.writeFileString(file, text, { flag: "wx", mode: ONLY_OWNER })

  return records.length
})

export const restore = Effect.fn("Backup.restore")(function* (file: string) {
  const files = yield* FileSystem.FileSystem
  const text = yield* files.readFileString(file)
  const records = yield* SqlBackup.fromText(text)
  yield* SqlBackup.load(records)

  return records.length
})
