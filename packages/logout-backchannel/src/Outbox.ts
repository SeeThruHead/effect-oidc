import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { AccountId, ClientId, SessionId } from "@effect-oidc/core/Ids"
import * as Deliveries from "@effect-oidc/core/Outbox"
import { WebUrl } from "@effect-oidc/core/Uris"
import { Outgoing } from "@effect-oidc/outgoing/Outgoing"
import { Context, Duration, Effect, Layer, Option, Schema } from "effect"
import { HttpClientRequest } from "effect/http"
import { LogoutTokens } from "./LogoutTokens.ts"

const TIMEOUT = Duration.seconds(5)

const Delivery = Schema.Struct({
  client: ClientId,
  uri: WebUrl,
  account: AccountId,
  session: SessionId,
})
export type Delivery = typeof Delivery.Type

export class Outbox extends Context.Service<Outbox, Deliveries.Outbox<Delivery>>()(
  "@effect-oidc/logout-backchannel/Outbox",
) {
  static readonly layer = Layer.effect(
    Outbox,
    Effect.gen(function* () {
      const clients = yield* ClientRegistry
      const outgoing = yield* Outgoing
      const tokens = yield* LogoutTokens

      const post = Effect.fn("Outbox.post")(function* (delivery: Delivery) {
        yield* Effect.annotateCurrentSpan({ client: delivery.client })
        const client = yield* clients.find(delivery.client)
        if (Option.isNone(client)) return

        const token = yield* tokens.sign({ ...delivery, client: client.value })
        yield* HttpClientRequest.post(delivery.uri).pipe(
          HttpClientRequest.bodyUrlParams({ logout_token: token }),
          outgoing.client.execute,
          Effect.timeout(TIMEOUT),
        )
      })

      const outbox = yield* Deliveries.make({
        name: "logout-outbox",
        payload: Delivery,
        deliver: post,
      })

      return Outbox.of(outbox)
    }),
  )

  static readonly layerWorker = Layer.effectDiscard(Effect.flatMap(Outbox, ({ start }) => start))
}
