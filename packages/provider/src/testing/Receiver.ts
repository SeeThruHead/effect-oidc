import { Context, Effect, Layer, Predicate, Ref } from "effect"
import { HttpClient, HttpClientResponse } from "effect/http"
import * as Reached from "./Reached.ts"

export type Received = {
  readonly url: string
  readonly body: string
  readonly authorization: string
}

export class Receiver extends Context.Service<
  Receiver,
  {
    readonly received: Ref.Ref<ReadonlyArray<Received>>
    readonly statuses: Ref.Ref<number>
    readonly pages: Ref.Ref<Readonly<Record<string, string>>>
  }
>()("@effect-oidc/provider/testing/Receiver") {}

const Web = Layer.effectContext(
  Effect.gen(function* () {
    const received = yield* Ref.make<ReadonlyArray<Received>>([])
    const statuses = yield* Ref.make(200)
    const pages = yield* Ref.make<Readonly<Record<string, string>>>({})
    const client = HttpClient.make(
      Effect.fnUntraced(function* (request, url) {
        const body = Predicate.isTagged(request.body, "Uint8Array")
          ? new TextDecoder().decode(request.body.body)
          : ""
        yield* Ref.update(received, (all) => [
          ...all,
          { url: url.href, body, authorization: request.headers["authorization"] ?? "" },
        ])
        const status = yield* Ref.get(statuses)
        const known = yield* Ref.get(pages)
        const page = known[`${url.origin}${url.pathname}`]

        return HttpClientResponse.fromWeb(request, new Response(page ?? "", { status }))
      }),
    )

    return Context.make(Receiver, { received, statuses, pages }).pipe(
      Context.add(HttpClient.HttpClient, client),
    )
  }),
)

export const layer = Reached.layer.pipe(Layer.provideMerge(Web))

export const publish = Effect.fnUntraced(function* (url: string, page: string) {
  const { pages } = yield* Receiver

  yield* Ref.update(pages, (all) => ({ ...all, [url]: page }))
})

export const fetches = Effect.fnUntraced(function* (url: string) {
  const { received } = yield* Receiver
  const all = yield* Ref.get(received)

  return all.filter((each) => each.url === url).length
})
