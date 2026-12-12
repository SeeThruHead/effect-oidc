import * as Features from "@effect-oidc/provider/feature/Features"
import { isPublicClient, Client } from "@effect-oidc/provider/client/Client"
import { SecretChecks, EITHER_SECRET } from "@effect-oidc/provider/client/ClientAuthentication"
import { ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { RedirectUri, WebUrl } from "@effect-oidc/provider/identifier/Uris"
import { FederatedIdentity } from "@effect-oidc/provider/federated-credentials/FederatedCredentials"
import { GRANT_TYPE } from "@effect-oidc/provider/device/Devices"
import { ClientMetadata } from "@effect-oidc/provider/client-registration/ClientMetadata"
import { clientFrom } from "@effect-oidc/provider/client-registration/RegisteredClient"
import { Context, Effect, Layer, Option, Redacted, Schema } from "effect"
import { GroupId } from "../users/User.ts"
import { HeldSecret, bcryptIn, heldBy, isBcryptSecret, sha256In } from "./HeldSecret.ts"

const ALL = "all"

const SECRETS_KEPT = 2

const MINUTE = 60

const DAY = 86_400

export const ClientAccess = Schema.TaggedUnion({
  Everyone: {},
  Groups: { groups: Schema.Array(GroupId) },
})
export type ClientAccess = typeof ClientAccess.Type

export const isOpenToEveryone = ClientAccess.isAnyOf(["Everyone"])

export const ClientSettings = Schema.Struct({
  name: Schema.NonEmptyString.check(Schema.isMaxLength(100)),
  redirectUris: Schema.NonEmptyArray(RedirectUri),
  postLogoutRedirectUris: Schema.Array(RedirectUri),
  backchannelLogoutUri: Schema.optionalKey(WebUrl),
  frontchannelLogoutUri: Schema.optionalKey(WebUrl),
  launchUri: Schema.optionalKey(WebUrl),
  logoUri: Schema.optionalKey(WebUrl),
  isPublic: Schema.Boolean,
  pkce: Schema.Literals(["Required", "Optional"]),
  consent: Schema.Literals(["Required", "Implicit"]),
  devices: Schema.optionalKey(Schema.Literal(true)),
  pushed: Schema.optionalKey(Schema.Literal(true)),
  freshSignIn: Schema.optionalKey(Schema.Literal(true)),
  secondFactor: Schema.optionalKey(Schema.Literal(true)),
  darkLogoUri: Schema.optionalKey(WebUrl),
  accessMinutes: Schema.optionalKey(
    Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 60 })),
  ),
  refreshDays: Schema.optionalKey(Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 14 }))),
  federated: Schema.optionalKey(Schema.NonEmptyArray(FederatedIdentity)),
  machine: Schema.optionalKey(Schema.Literal(true)),
  readableTokens: Schema.optionalKey(Schema.Literal(true)),
  apiScopes: Schema.optionalKey(Schema.NonEmptyArray(Scope)),
  access: ClientAccess,
})
export type ClientSettings = typeof ClientSettings.Type

export const ClientView = Schema.Struct({
  id: ClientId,
  settings: ClientSettings,
  secrets: Schema.Int,
})
export type ClientView = typeof ClientView.Type

export class ClientRefused extends Schema.TaggedError<
  ClientRefused,
  { readonly brand: unique symbol }
>()("ClientRefused", { reason: Schema.String }) {}

export class NoSuchClient extends Schema.TaggedError<
  NoSuchClient,
  { readonly brand: unique symbol }
>()("NoSuchClient", {}) {}

export class ClientsUnavailable extends Schema.TaggedError<
  ClientsUnavailable,
  { readonly brand: unique symbol }
>()("ClientsUnavailable", { cause: Schema.Defect() }) {}

export type ClientError = ClientRefused | ClientsUnavailable | NoSuchClient

export type KnownClient = { readonly id: ClientId; readonly secrets: ReadonlyArray<HeldSecret> }

export type NewSecret = {
  readonly view: ClientView
  readonly secret: Option.Option<Redacted.Redacted>
}

const Stored = Schema.Struct({ settings: ClientSettings })

const decodeStored = Schema.decodeUnknownOption(Stored)

const decodeMetadata = Schema.decodeUnknownEffect(ClientMetadata)

const encodeSettings = Schema.encodeEffect(Schema.toCodecJson(ClientSettings))

const encodeFederated = Schema.encodeEffect(Schema.toCodecJson(Schema.Array(FederatedIdentity)))

const isRefused = Schema.is(ClientRefused)

const isKnown = Schema.is(Schema.Union([ClientRefused, NoSuchClient]))

const settle = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) =>
    isKnown(error) ? error : new ClientsUnavailable({ cause: error }),
  )

const metadataFor = (settings: ClientSettings) => ({
  client_name: settings.name,
  redirect_uris: settings.redirectUris,
  post_logout_redirect_uris: settings.postLogoutRedirectUris,
  token_endpoint_auth_method: settings.isPublic ? "none" : "client_secret_basic",
  grant_types: [
    "authorization_code",
    "refresh_token",
    ...(settings.devices === undefined ? [] : [GRANT_TYPE]),
    ...(settings.machine === undefined ? [] : ["client_credentials"]),
  ],
  ...(settings.readableTokens === undefined ? {} : { access_token_format: "jwt" }),
  ...(settings.pushed === undefined ? {} : { require_pushed_authorization_requests: true }),
  ...(settings.freshSignIn === undefined ? {} : { default_max_age: 0 }),
  ...(settings.secondFactor === undefined ? {} : { second_factor: true }),
  ...(settings.darkLogoUri === undefined ? {} : { logo_dark_uri: settings.darkLogoUri }),
  ...(settings.accessMinutes === undefined
    ? {}
    : { access_token_lifetime: settings.accessMinutes * MINUTE }),
  ...(settings.refreshDays === undefined
    ? {}
    : { refresh_token_lifetime: settings.refreshDays * DAY }),
  ...(isOpenToEveryone(settings.access) ? {} : { allowed_groups: settings.access.groups }),
  ...(settings.backchannelLogoutUri === undefined
    ? {}
    : { backchannel_logout_uri: settings.backchannelLogoutUri }),
  ...(settings.frontchannelLogoutUri === undefined
    ? {}
    : {
        frontchannel_logout_uri: settings.frontchannelLogoutUri,
        frontchannel_logout_session_required: true,
      }),
  ...(settings.logoUri === undefined ? {} : { logo_uri: settings.logoUri }),
  ...(settings.launchUri === undefined ? {} : { initiate_login_uri: settings.launchUri }),
})

const viewOf = (client: Client): Option.Option<ClientView> =>
  Option.map(decodeStored(client.metadata), ({ settings }) => ({
    id: client.id,
    settings,
    secrets: heldBy(client).length,
  }))

const acceptingEither = (client: Client): Client =>
  isPublicClient(client.authentication)
    ? client
    : { ...client, authentication: { ...client.authentication, method: EITHER_SECRET } }

export class Clients extends Context.Service<
  Clients,
  {
    readonly create: (
      settings: ClientSettings,
      known?: KnownClient,
    ) => Effect.Effect<NewSecret, ClientRefused | ClientsUnavailable>
    readonly update: (
      id: ClientId,
      settings: ClientSettings,
    ) => Effect.Effect<ClientView, ClientError>
    readonly newSecret: (id: ClientId) => Effect.Effect<NewSecret, ClientError>
    readonly dropOldSecrets: (id: ClientId) => Effect.Effect<ClientView, ClientError>
    readonly remove: (id: ClientId) => Effect.Effect<void, ClientsUnavailable>
    readonly find: (id: ClientId) => Effect.Effect<Client, ClientError>
    readonly list: Effect.Effect<ReadonlyArray<ClientView>, ClientsUnavailable>
  }
>()("@effect-oidc/product/Clients") {
  static readonly layer = Layer.effect(
    Clients,
    Effect.gen(function* () {
      const { scopeNames } = yield* ProviderConfig
      const secrets = yield* Secrets
      const table = yield* Table.make("clients", Client)

      const clientFor = Effect.fnUntraced(
        function* (id: ClientId, settings: ClientSettings, held: ReadonlyArray<HeldSecret>) {
          const metadata = metadataFor(settings)
          const known = yield* decodeMetadata(metadata)
          const stored = yield* encodeSettings(settings)
          const federated = yield* encodeFederated(settings.federated ?? [])
          const kept = settings.isPublic ? [] : held

          return acceptingEither(
            clientFrom({
              id,
              registration: {
                given: {
                  ...metadata,
                  settings: stored,
                  bcrypt_secrets: bcryptIn(kept),
                  federated_identities: federated,
                },
                known,
                redirectUris: settings.redirectUris,
              },
              secrets: sha256In(kept),
              scopes: [...scopeNames, ...(settings.apiScopes ?? [])],
              pkce: settings.pkce,
              consent: settings.consent,
            }),
          )
        },
        Effect.mapError((error) => new ClientRefused({ reason: error.message })),
      )

      const put = (client: Client) => table.put(client.id, client, { tags: [ALL] })

      const shown = Effect.fnUntraced(function* (client: Client) {
        const view = viewOf(client)
        if (Option.isNone(view)) return yield* new NoSuchClient()

        return view.value
      })

      const mint = Effect.gen(function* () {
        const secret = yield* secrets.mint((text) => text)

        const held = HeldSecret.cases.Sha256.make({ hash: yield* secrets.hash(secret) })

        return { secret: Redacted.make(secret), held }
      })

      const create = Effect.fn("Clients.create")(
        function* (settings: ClientSettings, known?: KnownClient) {
          const id = known?.id ?? (yield* secrets.mintId((text) => ClientId.make(text)))
          const { held, secret } = yield* mint
          const client = yield* clientFor(id, settings, known?.secrets ?? [held])
          const isNew = yield* table.insert(id, client, { tags: [ALL] })
          if (!isNew) return yield* new ClientRefused({ reason: "this client id is taken" })

          return {
            view: { id, settings, secrets: heldBy(client).length },
            secret: known === undefined && !settings.isPublic ? Option.some(secret) : Option.none(),
          }
        },
        Effect.mapError((error) =>
          isRefused(error) ? error : new ClientsUnavailable({ cause: error }),
        ),
      )

      const find = Effect.fn("Clients.find")(function* (id: ClientId) {
        const found = yield* table.find(id)
        if (Option.isNone(found)) return yield* new NoSuchClient()

        return found.value
      }, settle)

      const update = Effect.fn("Clients.update")(function* (
        id: ClientId,
        settings: ClientSettings,
      ) {
        const current = yield* find(id)
        const client = yield* clientFor(id, settings, heldBy(current))
        yield* put(client)

        return yield* shown(client)
      }, settle)

      const withSecrets = Effect.fnUntraced(function* (
        id: ClientId,
        choose: (held: ReadonlyArray<HeldSecret>) => ReadonlyArray<HeldSecret>,
      ) {
        const current = yield* find(id)
        const { settings } = yield* shown(current)
        const client = yield* clientFor(id, settings, choose(heldBy(current)))
        yield* put(client)

        return yield* shown(client)
      })

      const newSecret = Effect.fn("Clients.newSecret")(function* (id: ClientId) {
        const { held, secret } = yield* mint
        const view = yield* withSecrets(id, (older) => [held, ...older].slice(0, SECRETS_KEPT))

        return { view, secret: view.secrets === 0 ? Option.none() : Option.some(secret) }
      }, settle)

      const dropOldSecrets = Effect.fn("Clients.dropOldSecrets")(function* (id: ClientId) {
        return yield* withSecrets(id, (held) => held.slice(0, 1))
      }, settle)

      return Clients.of({
        create,
        update,
        newSecret,
        dropOldSecrets,
        remove: (id) =>
          table.remove(id).pipe(
            Effect.asVoid,
            Effect.mapError((cause) => new ClientsUnavailable({ cause })),
          ),
        find,
        list: table.tagged(ALL).pipe(
          Effect.mapBoth({
            onSuccess: (clients) => clients.flatMap((client) => Option.toArray(viewOf(client))),
            onFailure: (cause) => new ClientsUnavailable({ cause }),
          }),
        ),
      })
    }),
  )
}

export const layerBcrypt = Layer.effectDiscard(
  Features.add([SecretChecks.entry("bcrypt", isBcryptSecret)]),
)
