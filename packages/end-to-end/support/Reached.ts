import { Connector } from "@effect-oidc/provider/outgoing/Connector"
import { Outgoing } from "@effect-oidc/provider/outgoing/Outgoing"
import { Effect, Layer } from "effect"
import { HttpClient } from "effect/http"
import { Dns, NetAddress } from "effect/net"

const Plain = Layer.effect(
  Connector,
  Effect.map(HttpClient.HttpClient, (http) =>
    Connector.of({ connect: ({ request }) => http.execute(request) }),
  ),
)

const Public = Layer.succeed(
  Dns.Dns,
  Dns.make({ lookup: () => Effect.succeed([NetAddress.ipFromStringUnsafe("8.8.8.8")]) }),
)

export const layer = Outgoing.layer().pipe(Layer.provide(Plain), Layer.provide(Public))
