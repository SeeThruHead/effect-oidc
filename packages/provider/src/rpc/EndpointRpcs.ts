import { Answer, Call, Endpoints } from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { Effect, Option, Schema } from "effect"
import { Rpc, RpcGroup } from "effect/rpc"

export class NoSuchEndpoint extends Schema.TaggedError<
  NoSuchEndpoint,
  { readonly brand: unique symbol }
>()("NoSuchEndpoint", { endpoint: Schema.String }) {}

export class EndpointRpcs extends RpcGroup.make(
  Rpc.make("oidc.endpoints", { success: Schema.Array(Schema.String) }),
  Rpc.make("oidc.call", {
    payload: { endpoint: Schema.String, call: Call },
    success: Answer,
    error: NoSuchEndpoint,
  }),
) {}

export const layer = EndpointRpcs.toLayer(
  Effect.gen(function* () {
    const endpoints = yield* Features.view(Endpoints)

    return EndpointRpcs.of({
      "oidc.endpoints": () => endpoints.names,
      "oidc.call": Effect.fn("EndpointRpcs.call")(function* ({ call, endpoint }) {
        const found = yield* endpoints.find(endpoint)
        if (Option.isNone(found)) return yield* new NoSuchEndpoint({ endpoint })

        return yield* found.value.handle(call)
      }),
    })
  }),
)
