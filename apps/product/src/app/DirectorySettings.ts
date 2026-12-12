import { Security, type BindPassword } from "@effect-oidc/ldap/Directory"
import { FilterText } from "@effect-oidc/ldap/Filter"
import { Config, Duration, Effect, FileSystem, Option, Schema } from "effect"
import { GroupName } from "../groups/Groups.ts"
import { SettingsInvalid } from "./SettingsInvalid.ts"

const PORTS = { starttls: 389, implicit: 636, none: 389 } as const

const Protection = Schema.Literals(["starttls", "implicit", "none"])

export type Attributes = {
  readonly personId: string
  readonly username: string
  readonly email: string
  readonly firstName: string
  readonly lastName: string
  readonly groupId: string
  readonly groupName: string
  readonly member: string
}

export type DirectorySettings = {
  readonly host: string
  readonly port: number
  readonly security: Security
  readonly dn: string
  readonly password: BindPassword
  readonly base: string
  readonly people: FilterText
  readonly groups: FilterText
  readonly attributes: Attributes
  readonly adminGroup: Option.Option<GroupName>
  readonly emailsVerified: boolean
  readonly every: Duration.Duration
}

const decodePassword = Schema.decodeEffect(Schema.RedactedFromValue(Schema.NonEmptyString))

const text = (name: string, usual: string) =>
  Config.NonEmptyString(name).pipe(Config.withDefault(usual))

const filter = (name: string, usual: string) =>
  Config.schema(FilterText, name).pipe(Config.withDefault(FilterText.make(usual)))

const securityFor = (protection: typeof Protection.Type, servername: string): Security => {
  if (protection === "none") return Security.cases.Plain.make({})
  if (protection === "implicit") return Security.cases.Implicit.make({ servername })

  return Security.cases.StartTls.make({ servername })
}

const readPassword = Effect.gen(function* () {
  const files = yield* FileSystem.FileSystem
  const path = yield* Config.String("OIDC_LDAP_PASSWORD_FILE")
  const written = yield* files.readFileString(path).pipe(
    Effect.flatMap((password) => decodePassword(password.trim())),
    Effect.mapError((cause) => new SettingsInvalid({ setting: path, cause })),
  )

  return written
})

const readAttributes = Config.all({
  personId: text("OIDC_LDAP_PERSON_ID", "entryUUID"),
  username: text("OIDC_LDAP_USERNAME", "uid"),
  email: text("OIDC_LDAP_EMAIL", "mail"),
  firstName: text("OIDC_LDAP_FIRST_NAME", "givenName"),
  lastName: text("OIDC_LDAP_LAST_NAME", "sn"),
  groupId: text("OIDC_LDAP_GROUP_ID", "entryUUID"),
  groupName: text("OIDC_LDAP_GROUP_NAME", "cn"),
  member: text("OIDC_LDAP_MEMBER", "member"),
})

const readFor = Effect.fnUntraced(function* (host: string) {
  const protection = yield* Config.schema(Protection, "OIDC_LDAP_SECURITY").pipe(
    Config.withDefault("starttls" as const),
  )
  const minutes = yield* Config.Int("OIDC_LDAP_EVERY_MINUTES").pipe(Config.withDefault(60))
  const settings: DirectorySettings = {
    host,
    port: yield* Config.Int("OIDC_LDAP_PORT").pipe(Config.withDefault(PORTS[protection])),
    security: securityFor(protection, host),
    dn: yield* Config.NonEmptyString("OIDC_LDAP_BIND_DN"),
    password: yield* readPassword,
    base: yield* Config.NonEmptyString("OIDC_LDAP_BASE"),
    people: yield* filter("OIDC_LDAP_PEOPLE", "(objectClass=inetOrgPerson)"),
    groups: yield* filter("OIDC_LDAP_GROUPS", "(objectClass=groupOfNames)"),
    attributes: yield* readAttributes,
    adminGroup: yield* Config.option(Config.schema(GroupName, "OIDC_LDAP_ADMIN_GROUP")),
    emailsVerified: yield* Config.Boolean("OIDC_LDAP_EMAILS_VERIFIED").pipe(
      Config.withDefault(false),
    ),
    every: Duration.minutes(Math.max(minutes, 1)),
  }

  return settings
})

export const readDirectorySettings = Effect.gen(function* () {
  const host = yield* Config.option(Config.NonEmptyString("OIDC_LDAP_HOST"))

  return yield* Effect.transposeOption(Option.map(host, readFor))
})
