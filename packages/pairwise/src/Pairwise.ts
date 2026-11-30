import { ClientDocuments } from "@effect-oidc/client-documents/ClientDocuments"
import type { Client } from "@effect-oidc/core/Client"
import { Subject, type AccountId } from "@effect-oidc/core/Ids"
import { InvalidClientMetadata } from "@effect-oidc/core/OAuthError"
import { Secrets } from "@effect-oidc/core/Secrets"
import { Subjects } from "@effect-oidc/core/Subjects"
import { WebUrl } from "@effect-oidc/core/Uris"
import { Registrations, type RegistrationCheck } from "@effect-oidc/registration/Registrations"
import { Array, Effect, Layer, Option, Redacted, Schema } from "effect"

const Settings = Schema.Struct({
  subject_type: Schema.optionalKey(Schema.Literals(["public", "pairwise"])),
  sector_identifier_uri: Schema.optionalKey(WebUrl),
})

const decodeSettings = Schema.decodeUnknownOption(Settings)

const decodeSector = Schema.decodeUnknownEffect(Settings)

const decodeUris = Schema.decodeEffect(Schema.fromJsonString(Schema.Array(Schema.String)))

const settingsOf = (metadata: Schema.JsonObject): typeof Settings.Type =>
  Option.getOrElse(decodeSettings(metadata), () => ({}))

const hostOf = (uri: string): string => new URL(uri).host

const sectorOf = (client: Client): string => {
  const uri = settingsOf(client.metadata).sector_identifier_uri

  return hostOf(uri ?? client.redirectUris[0] ?? `https://${client.id}`)
}

export const layer = (options: { readonly salt: Redacted.Redacted }) =>
  Layer.effect(
    Subjects,
    Effect.gen(function* () {
      const secrets = yield* Secrets

      const pairwise = Effect.fnUntraced(function* (client: Client, account: AccountId) {
        const hash = yield* secrets.hash(
          [sectorOf(client), account, Redacted.value(options.salt)].join(" "),
        )

        return Subject.make(hash)
      })

      return Subjects.of({
        types: ["public", "pairwise"],
        of: (client, account) =>
          settingsOf(client.metadata).subject_type === "pairwise"
            ? pairwise(client, account)
            : Effect.succeed(Subject.make(account)),
      })
    }),
  )

const hosts = (uris: ReadonlyArray<string>): ReadonlyArray<string> => Array.dedupe(uris.map(hostOf))

const refuse = (description: string) => new InvalidClientMetadata({ description })

export const layerRegistration = Layer.effectDiscard(
  Effect.gen(function* () {
    const documents = yield* ClientDocuments
    const registrations = yield* Registrations

    const listed = Effect.fnUntraced(function* (url: WebUrl) {
      return yield* documents.text(url).pipe(
        Effect.flatMap(decodeUris),
        Effect.mapError(() => refuse("sector_identifier_uri could not be read")),
      )
    })

    const check: RegistrationCheck = Effect.fn("Pairwise.check")(function* ({
      given,
      redirectUris,
    }) {
      const settings = yield* Effect.mapError(decodeSector(given), () =>
        refuse("subject_type or sector_identifier_uri is not valid"),
      )
      if (settings.sector_identifier_uri === undefined) {
        const isClear = settings.subject_type !== "pairwise" || hosts(redirectUris).length === 1

        return isClear ? undefined : yield* refuse("sector_identifier_uri is required")
      }

      const allowed = yield* listed(settings.sector_identifier_uri)
      if (!redirectUris.every((uri) => allowed.includes(uri)))
        return yield* refuse("sector_identifier_uri does not list every redirect URI")
    })

    yield* registrations.checks.add("pairwise", check)
  }),
)
