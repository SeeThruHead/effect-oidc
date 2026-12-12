import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import * as Features from "../feature/Features.ts"
import { Client } from "../client/Client.ts"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import { ClientId, SecretHash } from "../identifier/Ids.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import { InvalidClientMetadata, InvalidRedirectUri } from "../endpoint/OAuthError.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import type { RecordsError } from "../storage/Records.ts"
import * as Feature from "../feature/Feature.ts"
import { ResponseTypes, normalized } from "../authorization/ResponseType.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import { GrantTypes } from "../token/TokenEndpoint.ts"
import { RedirectUri } from "../identifier/Uris.ts"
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
import { clientFrom, methodOf, usesSecret } from "./RegisteredClient.ts"

const decodeMetadata = Schema.decodeUnknownEffect(ClientMetadata)

const decodeRedirectUris = Schema.decodeUnknownEffect(Schema.Array(RedirectUri))

const Registered = Schema.Struct({
  client: ClientId,
  token: SecretHash,
  issuedAt: Schema.DateTimeUtc,
  metadata: Schema.JsonObject,
})
export type Registered = typeof Registered.Type

export type RegistrationError = InvalidClientMetadata | InvalidRedirectUri | RecordsError

export type RegistrationCheck = (
  registration: Registration,
) => Effect.Effect<void, InvalidClientMetadata | InvalidRedirectUri | RecordsError>

export type Issued = {
  readonly registered: Registered
  readonly token: Redacted.Redacted
  readonly secret: Option.Option<Redacted.Redacted>
}

const refuse = (description: string) => new InvalidClientMetadata({ description })

const FETCHED = [
  "backchannel_client_notification_endpoint",
  "backchannel_logout_uri",
  "jwks_uri",
  "request_uris",
  "sector_identifier_uri",
]

const isFetchable = (address: Schema.Json, mayFetch: (url: URL) => boolean): boolean =>
  Predicate.isString(address) && URL.canParse(address) && mayFetch(new URL(address))

const isWithin = (asked: ReadonlyArray<string>, offered: ReadonlyArray<string>): boolean =>
  asked.every((name) => offered.includes(name))

const keysAreClear = (metadata: ClientMetadata): boolean => {
  const given = [metadata.jwks, metadata.jwks_uri].filter((each) => each !== undefined).length
  if (methodOf(metadata) === "private_key_jwt") return given === 1

  return given <= 1
}

export const RegistrationChecks = Feature.slot<RegistrationCheck>("RegistrationChecks")

export class Registrations extends Context.Service<
  Registrations,
  {
    readonly register: (metadata: Schema.Json) => Effect.Effect<Issued, RegistrationError>
    readonly find: (client: ClientId) => Effect.Effect<Option.Option<Registered>, RecordsError>
    readonly replace: (
      registered: Registered,
      metadata: Schema.Json,
    ) => Effect.Effect<Issued, RegistrationError>
    readonly remove: (client: ClientId) => Effect.Effect<void, RecordsError>
  }
>()("@effect-oidc/provider/client-registration/Registrations") {
  static readonly layer = (options: { readonly pkce: "Required" | "Optional" }) =>
    Layer.effect(
      Registrations,
      Effect.gen(function* () {
        const config = yield* ProviderConfig
        const authentication = yield* ClientAuthentication
        const grantTypes = yield* Features.view(GrantTypes)
        const responseTypes = yield* Features.view(ResponseTypes)
        const keys = yield* KeyStore
        const documents = yield* ClientDocuments
        const secrets = yield* Secrets
        const clients = yield* Table.make("clients", Client)
        const registrations = yield* Table.make("registrations", Registered)
        const checks = yield* Features.view(RegistrationChecks)

        const checkAddresses = Effect.fnUntraced(function* (given: Schema.JsonObject) {
          const addresses = FETCHED.flatMap((name) => Array.ensure(given[name] ?? []))
          if (!addresses.every((address) => isFetchable(address, documents.mayFetch)))
            return yield* refuse("the provider may not call one of the client's addresses")
        })

        const checkOffered = Effect.fnUntraced(function* (metadata: ClientMetadata) {
          const methods = yield* authentication.methods
          const grants = yield* grantTypes.names
          const responses = yield* responseTypes.names
          const algorithms: ReadonlyArray<string> = yield* keys.algorithms
          const signing = [
            metadata.id_token_signed_response_alg,
            metadata.userinfo_signed_response_alg,
            metadata.authorization_signed_response_alg,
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

        const read = Effect.fnUntraced(function* (metadata: Schema.Json, before?: Client) {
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
            ...(before
              ? {
                  before: {
                    client: before.id,
                    given: before.metadata,
                    redirectUris: before.redirectUris,
                  },
                }
              : {}),
          }
          const extra = yield* checks.all
          yield* checkOffered(known)
          yield* checkAddresses(given)
          yield* Effect.forEach(extra, (check) => check(registration), { discard: true })

          return registration
        })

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

          yield* clients.put(
            id,
            clientFrom({
              id,
              registration: wanted,
              secrets: usesSecret(method) ? [secretHash] : [],
              scopes: config.scopeNames,
              pkce: options.pkce,
            }),
            {},
          )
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
          const current = yield* clients.find(registered.client)
          const wanted = yield* read(metadata, Option.getOrUndefined(current))

          return yield* issue(registered.client, registered.issuedAt, wanted)
        })

        const remove = Effect.fn("Registrations.remove")(function* (client: ClientId) {
          yield* clients.remove(client)
          yield* registrations.remove(client)
        })

        return Registrations.of({ register, find: registrations.find, replace, remove })
      }),
    )
}
