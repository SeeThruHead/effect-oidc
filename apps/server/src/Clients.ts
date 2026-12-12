import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { ClientMetadata } from "@effect-oidc/provider/client-registration/ClientMetadata"
import { clientFrom } from "@effect-oidc/provider/client-registration/RegisteredClient"
import { Effect, FileSystem, Layer, Option, Schema } from "effect"
import { Settings, SettingsInvalid, type ConfiguredClient } from "./Settings.ts"

const decodeMetadata = Schema.decodeUnknownEffect(ClientMetadata)

const decodeRedirectUris = Schema.decodeUnknownEffect(Schema.Array(RedirectUri))

const consents = { required: "Required", implicit: "Implicit" } as const

const challenges = { required: "Required", optional: "Optional" } as const

const registrationFor = Effect.fnUntraced(function* ({ metadata }: ConfiguredClient) {
  const known = yield* decodeMetadata(metadata)

  return {
    given: metadata,
    known,
    redirectUris: yield* decodeRedirectUris(known.redirect_uris ?? []),
  }
})

const secretOf = Effect.fnUntraced(function* (configured: ConfiguredClient) {
  const files = yield* FileSystem.FileSystem
  const file = Option.fromUndefinedOr(configured.client_secret_file)
  const read = yield* Effect.transposeOption(Option.map(file, (path) => files.readFileString(path)))

  return Option.orElse(
    Option.map(read, (text) => text.trim()),
    () => Option.fromUndefinedOr(configured.client_secret),
  )
})

const clientOf = Effect.fnUntraced(function* (configured: ConfiguredClient) {
  const { scopeNames } = yield* ProviderConfig
  const secrets = yield* Secrets
  const registration = yield* registrationFor(configured)
  const secret = yield* secretOf(configured)
  const hash = yield* Effect.transposeOption(Option.map(secret, secrets.hash))

  return clientFrom({
    id: configured.client_id,
    registration,
    secrets: Option.toArray(hash),
    scopes: scopeNames,
    pkce: challenges[configured.pkce ?? "required"],
    consent: consents[configured.consent ?? "implicit"],
  })
})

const invalid = (configured: ConfiguredClient) => (cause: Readonly<Record<"_tag", string>>) =>
  new SettingsInvalid({ path: `client ${configured.client_id}`, cause })

export const layer = Layer.unwrap(
  Effect.gen(function* () {
    const settings = yield* Settings
    const clients = yield* Effect.forEach(settings.clients, (configured) =>
      Effect.mapError(clientOf(configured), invalid(configured)),
    )

    return ClientRegistry.layerStaticAndRecords(clients)
  }),
)
