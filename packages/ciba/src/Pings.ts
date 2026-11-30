import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import type { Client } from "@effect-oidc/core/Client"
import { ClientId } from "@effect-oidc/core/Ids"
import * as Outbox from "@effect-oidc/core/Outbox"
import { WebUrl } from "@effect-oidc/core/Uris"
import { Outgoing } from "@effect-oidc/outgoing/Outgoing"
import { Context, Duration, Effect, Layer, Option, Schema } from "effect"
import { HttpClientRequest } from "effect/http"

const TIMEOUT = Duration.seconds(5)

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({
    backchannel_token_delivery_mode: Schema.Literal("ping"),
    backchannel_client_notification_endpoint: WebUrl,
  }),
)

const Ping = Schema.Struct({ client: ClientId, id: Schema.String, token: Schema.String })
export type Ping = typeof Ping.Type

export const addressOf = ({ metadata }: Client): Option.Option<WebUrl> =>
  Option.map(
    decodeSettings(metadata),
    (settings) => settings.backchannel_client_notification_endpoint,
  )

export class Pings extends Context.Service<Pings, Outbox.Outbox<Ping>>()(
  "@effect-oidc/ciba/Pings",
) {
  static readonly layer = Layer.effect(
    Pings,
    Effect.gen(function* () {
      const clients = yield* ClientRegistry
      const outgoing = yield* Outgoing

      const deliver = Effect.fn("Pings.deliver")(function* ({ client, id, token }: Ping) {
        const found = yield* clients.find(client)
        const address = Option.flatMap(found, addressOf)
        if (Option.isNone(address)) return

        yield* HttpClientRequest.post(address.value).pipe(
          HttpClientRequest.bearerToken(token),
          HttpClientRequest.bodyJsonUnsafe({ auth_req_id: id }),
          outgoing.client.execute,
          Effect.timeout(TIMEOUT),
        )
      })

      const outbox = yield* Outbox.make({ name: "ciba-outbox", payload: Ping, deliver })

      return Pings.of(outbox)
    }),
  )

  static readonly layerWorker = Layer.effectDiscard(Effect.flatMap(Pings, ({ start }) => start))
}
