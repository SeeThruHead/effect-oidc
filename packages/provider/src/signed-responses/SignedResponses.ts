import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import type { Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import {
  ResponseMode,
  ResponseModes,
  sends,
  type Fields,
  type Send,
  type Target,
} from "../authorization/ResponseMode.ts"
import { TokenSigner } from "../token/TokenSigner.ts"
import { Context, DateTime, Duration, Effect, Option, Record, Schema } from "effect"

const LIFETIME = Duration.minutes(10)

const DEFAULT_ALGORITHM = "RS256"

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ authorization_signed_response_alg: Schema.String }),
)

const algorithmOf = (client: Client): string =>
  Option.match(decodeSettings(client.metadata), {
    onNone: () => DEFAULT_ALGORITHM,
    onSome: (settings) => settings.authorization_signed_response_alg,
  })

const carriers = Record.toEntries(sends)

const FIRST = 3

export class SignedResponses extends Context.Service<SignedResponses, Feature>()(
  "@effect-oidc/provider/signed-responses/SignedResponses",
) {
  static readonly layer = Features.layer(
    SignedResponses,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const clients = yield* ClientRegistry
      const keys = yield* KeyStore
      const signer = yield* TokenSigner

      const signed = Effect.fn("SignedResponses.signed")(function* (
        target: Target,
        fields: Fields,
      ) {
        const client = yield* clients.find(target.client).pipe(Effect.flatMap(Effect.fromOption))
        const now = yield* DateTime.now
        const expiresAt = DateTime.addDuration(now, LIFETIME)

        return yield* signer.sign({
          algorithm: algorithmOf(client),
          type: "JWT",
          claims: {
            ...fields,
            iss: issuer,
            aud: client.id,
            exp: Math.floor(DateTime.toEpochMillis(expiresAt) / 1000),
          },
        })
      })

      const sending =
        (send: Send): Send =>
        (target, fields) =>
          signed(target, fields).pipe(
            Effect.flatMap((response) => send(target, { response })),
            Effect.catch((error) =>
              Effect.as(
                Effect.logError(error),
                Endpoint.Reply.cases.Refused.make({
                  code: "server_error",
                  description: "the answer could not be signed",
                }),
              ),
            ),
          )

      return [
        ...carriers.map(([name, { carrier, send }], index) =>
          ResponseModes.entry(
            `${name}.jwt`,
            ResponseMode.Sends({ carrier, send: sending(send) }),
            FIRST + index,
          ),
        ),
        ResponseModes.entry(
          "jwt",
          ResponseMode.StandsFor({ mode: (usual) => `${usual}.jwt` }),
          FIRST + carriers.length,
        ),
        Endpoint.Metadata.entry(
          "jarm",
          Effect.map(keys.algorithms, (algorithms) => ({
            authorization_signing_alg_values_supported: [...algorithms],
          })),
        ),
      ]
    }),
  )
}
