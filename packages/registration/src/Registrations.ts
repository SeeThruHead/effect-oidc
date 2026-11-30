import { ClientDocuments } from "@effect-oidc/client-documents/ClientDocuments"
import { Client, type Authentication } from "@effect-oidc/core/Client"
import { ClientAuthentication } from "@effect-oidc/core/ClientAuthentication"
import { ClientId, Scope, SecretHash } from "@effect-oidc/core/Ids"
import { KeyStore } from "@effect-oidc/core/KeyStore"
import {
  InvalidClientMetadata,
  InvalidRedirectUri,
  type ServerError,
} from "@effect-oidc/core/OAuthError"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import type { RecordsError } from "@effect-oidc/core/Records"
import * as Registry from "@effect-oidc/core/Registry"
import { ResponseTypes, normalized } from "@effect-oidc/core/ResponseType"
import { Secrets } from "@effect-oidc/core/Secrets"
import { words } from "@effect-oidc/core/SpaceDelimited"
import * as Table from "@effect-oidc/core/Table"
import { GrantTypes } from "@effect-oidc/core/TokenEndpoint"
import { RedirectUri } from "@effect-oidc/core/Uris"
import {
  Array,
  Context,
  DateTime,
  Effect,
  Layer,
  Option,
  Predicate,
  Redacted,
  Schema,
} from "effect"
import { ClientMetadata, type Registration } from "./ClientMetadata.ts"

const DEFAULT_METHOD = "client_secret_basic"

const decodeMetadata = Schema.decodeUnknownEffect(ClientMetadata)

const decodeRedirectUris = Schema.decodeUnknownEffect(Schema.Array(RedirectUri))

const Registered = Schema.Struct({
  client: ClientId,
  token: SecretHash,
  issuedAt: Schema.DateTimeUtc,
  metadata: Schema.JsonObject,
})
export type Registered = typeof Registered.Type

export type RegistrationError =
  | InvalidClientMetadata
  | InvalidRedirectUri
  | RecordsError
  | ServerError

export type RegistrationCheck = (
  registration: Registration,
) => Effect.Effect<void, InvalidClientMetadata | InvalidRedirectUri>

export type Issued = {
  readonly registered: Registered
  readonly token: Redacted.Redacted
  readonly secret: Option.Option<Redacted.Redacted>
}

const refuse = (description: string) => new InvalidClientMetadata({ description })

const FETCHED = ["backchannel_logout_uri", "jwks_uri", "request_uris", "sector_identifier_uri"]

const isFetchable = (address: unknown, mayFetch: (url: URL) => boolean): boolean =>
  Predicate.isString(address) && URL.canParse(address) && mayFetch(new URL(address))

const addressName = (redirectUris: ReadonlyArray<RedirectUri>, id: ClientId): string => {
  const hosts = redirectUris.map((uri) => new URL(uri).host).filter((host) => host !== "")

  return hosts[0] ?? id
}

const usesSecret = (method: string): boolean => method.startsWith("client_secret_")

const isWithin = (asked: ReadonlyArray<string>, offered: ReadonlyArray<string>): boolean =>
  asked.every((name) => offered.includes(name))

const methodOf = (metadata: ClientMetadata): string =>
  metadata.token_endpoint_auth_method ?? DEFAULT_METHOD

const keysAreClear = (metadata: ClientMetadata): boolean => {
  const given = [metadata.jwks, metadata.jwks_uri].filter((each) => each !== undefined).length
  if (methodOf(metadata) === "private_key_jwt") return given === 1

  return given <= 1
}

export class Registrations extends Context.Service<
  Registrations,
  {
    readonly checks: Registry.Registry<RegistrationCheck>
    readonly register: (metadata: Schema.Json) => Effect.Effect<Issued, RegistrationError>
    readonly find: (client: ClientId) => Effect.Effect<Option.Option<Registered>, RecordsError>
    readonly replace: (
      registered: Registered,
      metadata: Schema.Json,
    ) => Effect.Effect<Issued, RegistrationError>
    readonly remove: (client: ClientId) => Effect.Effect<void, RecordsError>
  }
>()("@effect-oidc/registration/Registrations") {
  static readonly layer = (options: { readonly pkce: "Required" | "Optional" }) =>
    Layer.effect(
      Registrations,
      Effect.gen(function* () {
        const config = yield* ProviderConfig
        const authentication = yield* ClientAuthentication
        const grantTypes = yield* GrantTypes
        const responseTypes = yield* ResponseTypes
        const keys = yield* KeyStore
        const documents = yield* ClientDocuments
        const secrets = yield* Secrets
        const clients = yield* Table.make("clients", Client)
        const registrations = yield* Table.make("registrations", Registered)
        const checks = yield* Registry.make<RegistrationCheck>("RegistrationChecks")

        const checkAddresses = Effect.fnUntraced(function* (given: Schema.JsonObject) {
          const addresses = FETCHED.flatMap((name) => Array.ensure(given[name] ?? []))
          if (!addresses.every((address) => isFetchable(address, documents.mayFetch)))
            return yield* refuse("the provider may not call one of the client's addresses")
        })

        const checkOffered = Effect.fnUntraced(function* (metadata: ClientMetadata) {
          const methods = yield* authentication.methods.names
          const grants = yield* grantTypes.names
          const responses = yield* responseTypes.names
          const algorithms: ReadonlyArray<string> = yield* keys.algorithms
          const signing = [
            metadata.id_token_signed_response_alg,
            metadata.userinfo_signed_response_alg,
          ].filter((algorithm) => algorithm !== undefined)

          if (!isWithin([methodOf(metadata)], [...methods, "none"]))
            return yield* refuse("token_endpoint_auth_method is not supported")
          if (!isWithin(metadata.grant_types ?? [], grants))
            return yield* refuse("grant_types has a grant that is not supported")
          if (!isWithin((metadata.response_types ?? []).map(normalized), responses))
            return yield* refuse("response_types has a response that is not supported")
          if (!isWithin(signing, algorithms))
            return yield* refuse("a signing algorithm is not supported")
          if (!keysAreClear(metadata))
            return yield* refuse("give one of jwks and jwks_uri, as the client's method needs")
        })

        const redirectUrisOf = Effect.fnUntraced(function* (metadata: ClientMetadata) {
          const uris = yield* Effect.mapError(
            decodeRedirectUris(metadata.redirect_uris ?? []),
            () => new InvalidRedirectUri({ description: "a redirect URI is not allowed" }),
          )
          if (uris.length === 0)
            return yield* new InvalidRedirectUri({ description: "redirect_uris is required" })

          return uris
        })

        const read = Effect.fnUntraced(function* (metadata: Schema.Json) {
          const given = yield* Schema.decodeUnknownEffect(Schema.JsonObject)(metadata).pipe(
            Effect.mapError(() => refuse("client metadata is a JSON object")),
          )
          const known = yield* Effect.mapError(decodeMetadata(given), (error) =>
            refuse(error.message.replaceAll(/[^\x20-\x21\x23-\x5b\x5d-\x7e]+/g, " ").slice(0, 300)),
          )
          const registration: Registration = {
            given,
            known,
            redirectUris: yield* redirectUrisOf(known),
          }
          const extra = yield* checks.all
          yield* checkOffered(known)
          yield* checkAddresses(given)
          yield* Effect.forEach(extra, (check) => check(registration), { discard: true })

          return registration
        })

        const scopesFor = (metadata: ClientMetadata): ReadonlyArray<Scope> => {
          const asked = words(metadata.scope ?? "")

          return asked.length === 0
            ? config.scopeNames
            : config.scopeNames.filter((scope) => asked.includes(scope))
        }

        const clientFor = (
          id: ClientId,
          { given, known, redirectUris }: Registration,
          secretHashes: ReadonlyArray<SecretHash>,
        ): Client => {
          const method = methodOf(known)
          const application = known.application_type === "native" ? "Native" : "Web"
          const authenticated: Authentication =
            method === "none"
              ? { _tag: "Public" }
              : { _tag: "Confidential", method, secrets: secretHashes }
          const mayWaive = authenticated._tag === "Confidential" && application === "Web"

          return Client.make({
            id,
            name: known.client_name ?? addressName(redirectUris, id),
            application,
            authentication: authenticated,
            redirectUris,
            grantTypes: known.grant_types ?? ["authorization_code"],
            responseTypes: known.response_types ?? ["code"],
            scopes: scopesFor(known),
            consent: "Required",
            pkce: mayWaive ? options.pkce : "Required",
            idTokenAlgorithm: known.id_token_signed_response_alg ?? "RS256",
            metadata: given,
          })
        }

        const issue = Effect.fnUntraced(function* (
          id: ClientId,
          issuedAt: DateTime.Utc,
          wanted: Registration,
        ) {
          const method = methodOf(wanted.known)
          const secret = yield* secrets.mint((text) => text)
          const token = yield* secrets.mint((text) => text)
          const secretHash = yield* secrets.hash(secret)
          const registered: Registered = {
            client: id,
            token: yield* secrets.hash(token),
            issuedAt,
            metadata: wanted.given,
          }

          yield* clients.put(id, clientFor(id, wanted, usesSecret(method) ? [secretHash] : []), {})
          yield* registrations.put(id, registered, {})

          return {
            registered,
            token: Redacted.make(token),
            secret: usesSecret(method) ? Option.some(Redacted.make(secret)) : Option.none(),
          }
        })

        const register = Effect.fn("Registrations.register")(function* (metadata: Schema.Json) {
          const wanted = yield* read(metadata)
          const id = yield* secrets.mintId((text) => ClientId.make(text))
          const now = yield* DateTime.now

          return yield* issue(id, now, wanted)
        })

        const replace = Effect.fn("Registrations.replace")(function* (
          registered: Registered,
          metadata: Schema.Json,
        ) {
          const wanted = yield* read(metadata)

          return yield* issue(registered.client, registered.issuedAt, wanted)
        })

        const remove = Effect.fn("Registrations.remove")(function* (client: ClientId) {
          yield* clients.remove(client)
          yield* registrations.remove(client)
        })

        return Registrations.of({ checks, register, find: registrations.find, replace, remove })
      }),
    )
}
