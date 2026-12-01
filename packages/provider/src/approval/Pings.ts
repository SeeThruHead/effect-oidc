import { ClientId } from "../identifier/Ids.ts"
import * as Outbox from "../storage/Outbox.ts"
import { Context, Effect, Layer, Option, Schema } from "effect"
import * as Delivery from "./internal/Delivery.ts"

const Ping = Schema.Struct({ client: ClientId, id: Schema.String, token: Schema.String })
export type Ping = typeof Ping.Type

export class Pings extends Context.Service<Pings, Outbox.Outbox<Ping>>()(
  "@effect-oidc/provider/approval/Pings",
) {
  static readonly layer = Layer.effect(
    Pings,
    Effect.gen(function* () {
      const { recipient, send } = yield* Delivery.make("ping")

      const deliver = Effect.fn("Pings.deliver")(function* ({ client, id, token }: Ping) {
        const found = yield* recipient(client)
        if (Option.isNone(found)) return

        yield* send(found.value.address, token, { auth_req_id: id })
      })

      const outbox = yield* Outbox.make({ name: "ciba-outbox", payload: Ping, deliver })

      return Pings.of(outbox)
    }),
  )

  static readonly layerWorker = Layer.effectDiscard(Effect.flatMap(Pings, ({ start }) => start))
}
