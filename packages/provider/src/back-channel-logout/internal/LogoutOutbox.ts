import { ClientRegistry } from "../../client/ClientRegistry.ts"
import { AccountId, ClientId, SessionId } from "../../identifier/Ids.ts"
import * as Deliveries from "../../storage/Outbox.ts"
import { WebUrl } from "../../identifier/Uris.ts"
import { Outgoing } from "../../outgoing/Outgoing.ts"
import { Context, Duration, Effect, Layer, Option, Schema } from "effect"
import { HttpClientRequest } from "effect/http"
import { LogoutTokens } from "./LogoutTokens.ts"

const TIMEOUT = Duration.seconds(5)

const Delivery = Schema.Struct({
  client: ClientId,
  uri: WebUrl,
  account: AccountId,
  session: Schema.optionalKey(SessionId),
})
export type Delivery = typeof Delivery.Type

export class Outbox extends Context.Service<Outbox, Deliveries.Outbox<Delivery>>()(
  "@effect-oidc/provider/back-channel-logout/LogoutOutbox",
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
