import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import type { Client } from "../client/Client.ts"
import type { Registration } from "../client-registration/ClientMetadata.ts"
import { Subject, type AccountId } from "../identifier/Ids.ts"
import { InvalidClientMetadata } from "../endpoint/OAuthError.ts"
import { Secrets } from "../storage/Secrets.ts"
import type { RecordsError } from "../storage/Records.ts"
import * as Table from "../storage/Table.ts"
import { Subjects, SubjectsUnavailable } from "../account/Subjects.ts"
import { WebUrl } from "../identifier/Uris.ts"
import type { Feature } from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import {
  RegistrationChecks,
  Registrations,
  type RegistrationCheck,
} from "../client-registration/Registrations.ts"
import { Array, Context, Effect, Layer, Option, Redacted, Schema } from "effect"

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

const sectorIn = (metadata: Schema.JsonObject, redirectUris: ReadonlyArray<string>) =>
  Option.map(
    Option.fromUndefinedOr(settingsOf(metadata).sector_identifier_uri ?? redirectUris[0]),
    hostOf,
  )

const sectorNow = (client: Client): string =>
  Option.getOrElse(sectorIn(client.metadata, client.redirectUris), () =>
    hostOf(`https://${client.id}`),
  )

const typeIn = (metadata: Schema.JsonObject): string =>
  settingsOf(metadata).subject_type ?? "public"

const keepsType = ({ before, given }: Registration): boolean =>
  before === undefined || typeIn(before.given) === typeIn(given)

const Sector = Schema.Struct({ host: Schema.String })

const sectors = Table.make("pairwise-sectors", Sector)

export const layer = (options: { readonly salt: Redacted.Redacted }) =>
  Layer.effect(
    Subjects,
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const table = yield* sectors

      const sectorOf = Effect.fnUntraced(function* (
        client: Client,
      ): Effect.fn.Return<string, RecordsError> {
        const recorded = yield* table.find(client.id)
        if (Option.isSome(recorded)) return recorded.value.host

        const host = sectorNow(client)
        const isFirst = yield* table.insert(client.id, { host }, {})
        if (isFirst) return host

        return yield* sectorOf(client)
      })

      const pairwise = Effect.fnUntraced(
        function* (client: Client, account: AccountId) {
          const sector = yield* sectorOf(client)
          const hash = yield* secrets.hash(
            [sector, account, Redacted.value(options.salt)].join(" "),
          )

          return Subject.make(hash)
        },
        Effect.mapError((cause) => new SubjectsUnavailable({ cause })),
      )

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

export class PairwiseRegistration extends Context.Service<PairwiseRegistration, Feature>()(
  "@effect-oidc/provider/pairwise-subjects/PairwiseRegistration",
) {
  static readonly layer = Features.layer(
    PairwiseRegistration,
    Effect.gen(function* () {
      const documents = yield* ClientDocuments
      const table = yield* sectors
      yield* Registrations

      const listed = Effect.fnUntraced(function* (url: WebUrl) {
        return yield* documents.text(url).pipe(
          Effect.flatMap(decodeUris),
          Effect.mapError(() => refuse("sector_identifier_uri could not be read")),
        )
      })

      const recordedFor = ({ before }: Registration) =>
        before === undefined ? Effect.succeedNone : table.find(before.client)

      const keepsSector = Effect.fnUntraced(function* (registration: Registration) {
        const recorded = yield* recordedFor(registration)
        const wanted = sectorIn(registration.given, registration.redirectUris)

        return Option.match(recorded, {
          onNone: () => true,
          onSome: ({ host }) => Option.contains(wanted, host),
        })
      })

      const check: RegistrationCheck = Effect.fn("PairwiseSubjects.check")(
        function* (registration) {
          const { given, redirectUris } = registration
          if (!keepsType(registration)) return yield* refuse("subject_type cannot change")
          if (!(yield* keepsSector(registration)))
            return yield* refuse(
              "the sector cannot change; list new addresses at sector_identifier_uri",
            )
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
        },
      )

      return [RegistrationChecks.entry("pairwise", check)]
    }),
  )
}
