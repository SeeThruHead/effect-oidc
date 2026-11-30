import { Context, Effect, Layer, Ref } from "effect"
import { HttpClient, HttpClientResponse } from "effect/http"

export type Received = { readonly url: string; readonly body: string }

export class Receiver extends Context.Service<
  Receiver,
  {
    readonly received: Ref.Ref<ReadonlyArray<Received>>
    readonly statuses: Ref.Ref<number>
  }
>()("@effect-oidc/tests/Receiver") {}

export const layer = Layer.effectContext(
  Effect.gen(function* () {
    const received = yield* Ref.make<ReadonlyArray<Received>>([])
    const statuses = yield* Ref.make(200)
    const client = HttpClient.make(
      Effect.fnUntraced(function* (request, url) {
        const body =
          request.body._tag === "Uint8Array" ? new TextDecoder().decode(request.body.body) : ""
        yield* Ref.update(received, (all) => [...all, { url: url.href, body }])
        const status = yield* Ref.get(statuses)

        return HttpClientResponse.fromWeb(request, new Response("", { status }))
      }),
    )

    return Context.make(Receiver, { received, statuses }).pipe(
      Context.add(HttpClient.HttpClient, client),
    )
  }),
)
