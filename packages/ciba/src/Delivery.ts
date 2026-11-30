import type { Client } from "@effect-oidc/core/Client"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import type { ClientId } from "@effect-oidc/core/Ids"
import { WebUrl } from "@effect-oidc/core/Uris"
import { Outgoing } from "@effect-oidc/outgoing/Outgoing"
import { Duration, Effect, Option, Schema } from "effect"
import { HttpClientRequest, type HttpClientError } from "effect/http"

const TIMEOUT = Duration.seconds(5)

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({
    backchannel_token_delivery_mode: Schema.Literals(["ping", "push"]),
    backchannel_client_notification_endpoint: WebUrl,
  }),
)

const decodeMode = Schema.decodeUnknownOption(
  Schema.Struct({ backchannel_token_delivery_mode: Schema.Literals(["poll", "ping", "push"]) }),
)

export type Mode = "poll" | "ping" | "push"

export const modeOf = ({ metadata }: Client): Mode =>
  Option.match(decodeMode(metadata), {
    onNone: () => "poll",
    onSome: (settings) => settings.backchannel_token_delivery_mode,
  })

const addressFor =
  (mode: Mode) =>
  ({ metadata }: Client): Option.Option<WebUrl> =>
    decodeSettings(metadata).pipe(
      Option.filter((settings) => settings.backchannel_token_delivery_mode === mode),
      Option.map((settings) => settings.backchannel_client_notification_endpoint),
    )

const BUSY = [408, 425, 429]

const isRefusal = ({ response }: HttpClientError.HttpClientError): boolean => {
  if (response === undefined || BUSY.includes(response.status)) return false

  return response.status < 500
}

export const make = Effect.fnUntraced(function* (mode: Mode) {
  const clients = yield* ClientRegistry
  const outgoing = yield* Outgoing

  const recipient = Effect.fnUntraced(function* (id: ClientId) {
    const found = yield* clients.find(id)

    return Option.flatMap(found, (client) =>
      Option.map(addressFor(mode)(client), (address) => ({ address, client })),
    )
  })

  const send = (address: WebUrl, token: string, body: Schema.Json) =>
    HttpClientRequest.post(address).pipe(
      HttpClientRequest.bearerToken(token),
      HttpClientRequest.bodyJsonUnsafe(body),
      outgoing.client.execute,
      Effect.asVoid,
      Effect.catchIf(isRefusal, (error) => Effect.logWarning("an app refused a notice", error)),
      Effect.timeout(TIMEOUT),
    )

  return { recipient, send }
})
