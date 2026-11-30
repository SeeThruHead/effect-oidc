import type { Client } from "@effect-oidc/core/Client"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { KeyStore } from "@effect-oidc/core/KeyStore"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import {
  ResponseModes,
  sends,
  type Fields,
  type Send,
  type Target,
} from "@effect-oidc/core/ResponseMode"
import { TokenSigner } from "@effect-oidc/core/TokenSigner"
import { DateTime, Duration, Effect, Layer, Option, Record, Schema } from "effect"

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

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { issuer } = yield* ProviderConfig
    const clients = yield* ClientRegistry
    const keys = yield* KeyStore
    const metadata = yield* Endpoint.Metadata
    const modes = yield* ResponseModes
    const signer = yield* TokenSigner

    const signed = Effect.fn("Jarm.signed")(function* (target: Target, fields: Fields) {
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
            Effect.as(Effect.logError(error), {
              _tag: "Refused" as const,
              code: "server_error",
              description: "the answer could not be signed",
            }),
          ),
        )

    yield* Effect.forEach(
      carriers,
      ([name, { carrier, send }]) =>
        modes.add(`${name}.jwt`, { _tag: "Sends", carrier, send: sending(send) }),
      { discard: true },
    )
    yield* modes.add("jwt", { _tag: "StandsFor", mode: (usual) => `${usual}.jwt` })
    yield* metadata.add(
      "jarm",
      Effect.map(keys.algorithms, (algorithms) => ({
        authorization_signing_alg_values_supported: [...algorithms],
      })),
    )
  }),
)
