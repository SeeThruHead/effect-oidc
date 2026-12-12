import { SecretHash } from "@effect-oidc/provider/identifier/Ids"
import { RedirectUri, WebUrl } from "@effect-oidc/provider/identifier/Uris"
import { FederatedIdentity } from "@effect-oidc/provider/federated-credentials/FederatedCredentials"
import { Array, DateTime, HashMap, Option, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { ClientAccess, ClientSettings } from "../clients/Clients.ts"
import { BcryptHash, HeldSecret } from "../clients/HeldSecret.ts"
import { Email, Profile, type GroupId } from "../users/User.ts"
import type {
  Contents,
  CustomClaim,
  PocketClient,
  PocketGroup,
  PocketUser,
  StoredIdentity,
  StoredSecret,
} from "./PocketIdDatabase.ts"

export type KnownGroups = HashMap.HashMap<string, GroupId>

const decodeProfile = Schema.decodeUnknownEffect(Profile)

const decodeSettings = Schema.decodeUnknownEffect(ClientSettings)

const decodeIdentity = Schema.decodeUnknownOption(Schema.toCodecJson(FederatedIdentity))

const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))

const isRedirectUri = Schema.is(RedirectUri)

const isWebUrl = Schema.is(WebUrl)

const isSecretHash = Schema.is(SecretHash)

const isBcryptHash = Schema.is(BcryptHash)

const isEmail = Schema.is(Email)

const claimValue = (value: string): Schema.Json => Option.getOrElse(decodeJson(value), () => value)

const claimSet = (claims: ReadonlyArray<CustomClaim>): Schema.JsonObject =>
  Object.fromEntries(claims.map(({ key, value }) => [key, claimValue(value)] as const))

const groupsAmong = (known: KnownGroups, ids: ReadonlyArray<string>): ReadonlyArray<GroupId> =>
  Array.getSomes(ids.map((id) => HashMap.get(known, id)))

const groupsOf = ({ memberships }: Contents, user: PocketUser): ReadonlyArray<string> =>
  memberships.filter(({ user_id }) => user_id === user.id).map(({ user_group_id }) => user_group_id)

export const claimsOfGroup = ({ claims }: Contents, { id }: PocketGroup): Schema.JsonObject =>
  claimSet(claims.filter(({ user_group_id }) => user_group_id === id))

export const profileFor = (contents: Contents, user: PocketUser, known: KnownGroups) =>
  decodeProfile({
    username: user.username.toLowerCase(),
    ...(isEmail(user.email) ? { email: user.email } : {}),
    emailVerified: user.email_verified ?? false,
    firstName: user.first_name,
    lastName: user.last_name,
    admin: user.is_admin,
    disabled: user.disabled,
    groups: groupsAmong(known, groupsOf(contents, user)),
    claims: claimSet(contents.claims.filter(({ user_id }) => user_id === user.id)),
  })

const isLive =
  (now: DateTime.Utc) =>
  ({ expiresAt }: StoredSecret): boolean =>
    expiresAt === undefined || expiresAt === null || DateTime.isLessThan(now, expiresAt)

const bcryptFrom = (hash: string): Option.Option<HeldSecret> =>
  isBcryptHash(hash) ? Option.some(HeldSecret.cases.Bcrypt.make({ hash })) : Option.none()

const sha256From = (hex: string): Option.Option<HeldSecret> =>
  Result.getSuccess(Hex.decode(hex)).pipe(
    Option.map((bytes) => Base64Url.encode(bytes)),
    Option.filter(isSecretHash),
    Option.map((hash) => HeldSecret.cases.Sha256.make({ hash })),
  )

const heldFrom = ({ alg, hash }: StoredSecret): Option.Option<HeldSecret> => {
  if (alg === "bcrypt") return bcryptFrom(hash)

  return alg === "sha256" ? sha256From(hash) : Option.none()
}

export const secretsOf = (client: PocketClient, now: DateTime.Utc): ReadonlyArray<HeldSecret> =>
  Array.getSomes([
    ...(client.credentials?.secrets ?? []).filter(isLive(now)).map(heldFrom),
    bcryptFrom(client.secret ?? ""),
  ])

const accessOf = (
  { allowedGroups }: Contents,
  client: PocketClient,
  known: KnownGroups,
): ClientAccess => {
  const named = allowedGroups
    .filter(({ oidc_client_id }) => oidc_client_id === client.id)
    .map(({ user_group_id }) => user_group_id)
  const isRestricted = client.is_group_restricted ?? named.length > 0

  return isRestricted
    ? ClientAccess.cases.Groups.make({ groups: groupsAmong(known, named) })
    : ClientAccess.cases.Everyone.make({})
}

const isExactUri = (uri: string): boolean => isRedirectUri(uri) && !uri.includes("*")

const isInexactUri = (uri: string): boolean => !isExactUri(uri)

const optional = (key: "backchannelLogoutUri" | "launchUri", url: string | null | undefined) =>
  isWebUrl(url) ? { [key]: url } : {}

const whenSet = (key: "freshSignIn" | "pushed", isSet: boolean | undefined) =>
  isSet === true ? { [key]: true } : {}

const storedIdentities = (client: PocketClient): ReadonlyArray<StoredIdentity> =>
  client.credentials?.federatedIdentities ?? []

const given = (key: string, value: string | undefined) =>
  (value ?? "") === "" ? {} : { [key]: value }

const keysFrom = ({ issuer, jwks, publicKeys }: StoredIdentity) =>
  (publicKeys ?? []).length > 0
    ? { jwks: { keys: publicKeys } }
    : { jwks_uri: jwks || `${issuer.replace(/\/+$/, "")}/.well-known/jwks.json` }

const identityFrom = (client: PocketClient) => (stored: StoredIdentity) =>
  decodeIdentity({
    issuer: stored.issuer,
    subject: stored.subject || client.id,
    ...given("audience", stored.audience),
    ...(stored.replayProtection === true ? { single_use: true } : {}),
    ...keysFrom(stored),
  })

const identitiesOf = (client: PocketClient) =>
  Array.getSomes(storedIdentities(client).map(identityFrom(client)))

export const settingsFor = (contents: Contents, client: PocketClient, known: KnownGroups) =>
  decodeSettings({
    name: client.name ?? client.id,
    redirectUris: (client.callback_urls ?? []).filter(isExactUri),
    postLogoutRedirectUris: (client.logout_callback_urls ?? []).filter(isExactUri),
    ...optional("backchannelLogoutUri", client.backchannel_logout_url),
    ...optional("launchUri", client.launch_url),
    ...Option.match(Array.head(identitiesOf(client)), {
      onNone: () => ({}),
      onSome: () => ({ federated: identitiesOf(client) }),
    }),
    ...whenSet("freshSignIn", client.requires_reauthentication),
    ...whenSet("pushed", client.requires_pushed_authorization_requests),
    isPublic: client.is_public,
    pkce: client.pkce_enabled ? "Required" : "Optional",
    consent: (client.skip_consent ?? false) ? "Implicit" : "Required",
    access: accessOf(contents, client, known),
  })

export const refusedUris = ({ callback_urls }: PocketClient): ReadonlyArray<string> =>
  (callback_urls ?? []).filter(isInexactUri)

export const retirementOf = (client: PocketClient): string | undefined => {
  if (client.disabled ?? false) return "it is disabled"

  return client.client_type === "cimd" ? "it describes itself in a document" : undefined
}

const isWithoutSecret = (client: PocketClient, secrets: ReadonlyArray<HeldSecret>): boolean => {
  if (client.is_public || secrets.length > 0) return false

  return identitiesOf(client).length === 0
}

const hasLostIdentity = (client: PocketClient): boolean =>
  identitiesOf(client).length < storedIdentities(client).length

const hasLogo = ({ dark_image_type, image_type }: PocketClient): boolean =>
  [image_type, dark_image_type].some((type) => (type ?? "") !== "")

const isLostUrl = (url: string | null | undefined): boolean => (url ?? "") !== "" && !isWebUrl(url)

export const lossesOf = (
  client: PocketClient,
  secrets: ReadonlyArray<HeldSecret>,
): ReadonlyArray<string> => {
  const losses: ReadonlyArray<readonly [isLost: boolean, what: string]> = [
    [isWithoutSecret(client, secrets), "has no usable secret; make it a new one"],
    [hasLostIdentity(client), "lost an issuer it trusted: its keys or address cannot be used here"],
    [hasLogo(client), "had a logo; set its address again"],
    [
      (client.logout_callback_urls ?? []).some(isInexactUri),
      "lost an address to return to after signing out",
    ],
    [isLostUrl(client.backchannel_logout_url), "lost its address to tell about sign-outs"],
    [isLostUrl(client.launch_url), "lost the address to open it at"],
  ]

  return losses.flatMap(([isLost, what]) => (isLost ? [what] : []))
}
