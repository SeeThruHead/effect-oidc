import { FederatedIdentity } from "@effect-oidc/provider/federated-credentials/FederatedCredentials"
import { Array, Effect, Schema } from "effect"
import { Refused } from "../api/Contract.ts"
import { ApiDetails } from "../apis/Apis.ts"
import { ClientSettings, isOpenToEveryone } from "../clients/Clients.ts"
import { Group, type GroupName } from "../groups/Groups.ts"
import { Profile, type GroupId } from "../users/User.ts"

export type Field = readonly [name: string, value: string]

export type Fields = ReadonlyArray<Field>

const NO_CLAIMS = "{}"

export const valueOf = (fields: Fields, name: string): string =>
  fields.find(([key]) => key === name)?.[1] ?? ""

export const valuesOf = (fields: Fields, name: string): ReadonlyArray<string> =>
  fields.flatMap(([key, value]) => (key === name ? [value] : []))

export const isChecked = (fields: Fields, name: string): boolean =>
  fields.some(([key]) => key === name)

const checked = (name: string, isSet: boolean): Fields => (isSet ? [[name, "yes"]] : [])

const given = (name: string, value: string): Readonly<Record<string, string>> =>
  value === "" ? {} : { [name]: value }

const trimmed = (fields: Fields, name: string): string => valueOf(fields, name).trim()

const linesOf = (fields: Fields, name: string): ReadonlyArray<string> =>
  valueOf(fields, name)
    .split(/\s+/)
    .filter((line) => line !== "")

const Claims = Schema.fromJsonString(Schema.JsonObject, { space: 2 })

const decodeClaims = Schema.decodeEffect(Claims)

export const encodeClaims = Schema.encodeSync(Claims)

const refusing = (what: string) =>
  Effect.mapError(() => new Refused({ reason: `check the ${what} and try again` }))

const claimsIn = (fields: Fields) =>
  decodeClaims(valueOf(fields, "claims").trim() || NO_CLAIMS).pipe(
    Effect.mapError(() => new Refused({ reason: "the claims must be a JSON object" })),
  )

const decodeProfile = Schema.decodeUnknownEffect(Profile)

export const profileFields = (profile: Profile): Fields => [
  ["username", profile.username],
  ["email", profile.email ?? ""],
  ["firstName", profile.firstName],
  ["lastName", profile.lastName],
  ["claims", encodeClaims(profile.claims)],
  ...checked("emailVerified", profile.emailVerified),
  ...checked("admin", profile.admin),
  ...checked("disabled", profile.disabled),
  ...profile.groups.map((group) => ["groups", group] as const),
]

export const profileFrom = Effect.fn("Forms.profileFrom")(function* (fields: Fields) {
  const claims = yield* claimsIn(fields)
  const profile = decodeProfile({
    username: trimmed(fields, "username"),
    ...given("email", trimmed(fields, "email")),
    firstName: trimmed(fields, "firstName"),
    lastName: trimmed(fields, "lastName"),
    emailVerified: isChecked(fields, "emailVerified"),
    admin: isChecked(fields, "admin"),
    disabled: isChecked(fields, "disabled"),
    groups: valuesOf(fields, "groups"),
    claims,
  })

  return yield* refusing("username, email and names")(profile)
})

const GroupDetails = Schema.Struct({ name: Group.fields.name, claims: Group.fields.claims })

const decodeGroup = Schema.decodeUnknownEffect(GroupDetails)

export const groupFields = (group: {
  readonly name: GroupName
  readonly claims: Schema.JsonObject
}): Fields => [
  ["name", group.name],
  ["claims", encodeClaims(group.claims)],
]

export const groupFrom = Effect.fn("Forms.groupFrom")(function* (fields: Fields) {
  const claims = yield* claimsIn(fields)

  return yield* refusing("name")(decodeGroup({ name: trimmed(fields, "name"), claims }))
})

const decodeApi = Schema.decodeUnknownEffect(ApiDetails)

export const apiFields = ({ identifier, name, scopes }: ApiDetails): Fields => [
  ["name", name],
  ["identifier", identifier],
  ["scopes", scopes.join("\n")],
]

export const apiFrom = Effect.fn("Forms.apiFrom")(function* (fields: Fields) {
  const details = decodeApi({
    name: trimmed(fields, "name"),
    identifier: trimmed(fields, "identifier"),
    scopes: Array.dedupe(linesOf(fields, "scopes")),
  })

  return yield* refusing("name, the identifier, which is an absolute URI, and the scopes,")(details)
})

const decodeSettings = Schema.decodeUnknownEffect(ClientSettings)

const Federated = Schema.fromJsonString(
  Schema.toCodecJson(Schema.NonEmptyArray(FederatedIdentity)),
  { space: 2 },
)

const decodeFederated = Schema.decodeEffect(Federated)

const encodeFederated = Schema.encodeSync(Federated)

const groupsIn = ({ access }: ClientSettings): ReadonlyArray<GroupId> =>
  isOpenToEveryone(access) ? [] : access.groups

export const settingsFields = (settings: ClientSettings): Fields => [
  ["name", settings.name],
  ["redirectUris", settings.redirectUris.join("\n")],
  ["postLogoutRedirectUris", settings.postLogoutRedirectUris.join("\n")],
  ["backchannelLogoutUri", settings.backchannelLogoutUri ?? ""],
  ["frontchannelLogoutUri", settings.frontchannelLogoutUri ?? ""],
  ["launchUri", settings.launchUri ?? ""],
  ["logoUri", settings.logoUri ?? ""],
  ["darkLogoUri", settings.darkLogoUri ?? ""],
  ["accessMinutes", String(settings.accessMinutes ?? "")],
  ["refreshDays", String(settings.refreshDays ?? "")],
  ["federated", settings.federated === undefined ? "" : encodeFederated(settings.federated)],
  ["access", settings.access._tag],
  ...groupsIn(settings).map((group) => ["groups", group] as const),
  ...checked("isPublic", settings.isPublic),
  ...checked("pkce", settings.pkce === "Required"),
  ...checked("consent", settings.consent === "Required"),
  ...checked("devices", settings.devices === true),
  ...checked("pushed", settings.pushed === true),
  ...checked("freshSignIn", settings.freshSignIn === true),
  ...checked("secondFactor", settings.secondFactor === true),
  ...checked("machine", settings.machine === true),
  ...checked("readableTokens", settings.readableTokens === true),
  ...(settings.apiScopes ?? []).map((scope) => ["apiScopes", scope] as const),
]

const federatedFrom = Effect.fnUntraced(function* (fields: Fields) {
  const text = trimmed(fields, "federated")
  if (text === "") return {}
  const federated = yield* decodeFederated(text).pipe(
    Effect.mapError(
      () =>
        new Refused({
          reason: "each trusted issuer needs an issuer, a subject, and jwks_uri or jwks",
        }),
    ),
  )

  return { federated }
})

const ticked = (fields: Fields, name: string) => (isChecked(fields, name) ? { [name]: true } : {})

const chosen = (fields: Fields, name: string) => {
  const values = valuesOf(fields, name)

  return values.length === 0 ? {} : { [name]: values }
}

const numbered = (fields: Fields, name: string) => {
  const text = trimmed(fields, name)

  return text === "" ? {} : { [name]: Number(text) }
}

const accessFrom = (fields: Fields) =>
  valueOf(fields, "access") === "Groups"
    ? { _tag: "Groups", groups: valuesOf(fields, "groups") }
    : { _tag: valueOf(fields, "access") }

export const settingsFrom = Effect.fn("Forms.settingsFrom")(function* (fields: Fields) {
  const federated = yield* federatedFrom(fields)
  const settings = decodeSettings({
    ...federated,
    name: trimmed(fields, "name"),
    redirectUris: linesOf(fields, "redirectUris"),
    postLogoutRedirectUris: linesOf(fields, "postLogoutRedirectUris"),
    ...given("backchannelLogoutUri", trimmed(fields, "backchannelLogoutUri")),
    ...given("frontchannelLogoutUri", trimmed(fields, "frontchannelLogoutUri")),
    ...given("launchUri", trimmed(fields, "launchUri")),
    ...given("logoUri", trimmed(fields, "logoUri")),
    isPublic: isChecked(fields, "isPublic"),
    pkce: isChecked(fields, "pkce") ? "Required" : "Optional",
    consent: isChecked(fields, "consent") ? "Required" : "Implicit",
    ...ticked(fields, "devices"),
    ...ticked(fields, "pushed"),
    ...ticked(fields, "freshSignIn"),
    ...ticked(fields, "secondFactor"),
    ...ticked(fields, "machine"),
    ...ticked(fields, "readableTokens"),
    ...chosen(fields, "apiScopes"),
    ...given("darkLogoUri", trimmed(fields, "darkLogoUri")),
    ...numbered(fields, "accessMinutes"),
    ...numbered(fields, "refreshDays"),
    access: accessFrom(fields),
  })

  return yield* refusing("name, the lifetimes, and the addresses, which must be exact and secure,")(
    settings,
  )
})
