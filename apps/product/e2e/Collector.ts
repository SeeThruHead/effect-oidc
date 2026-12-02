import { BunHttpServer } from "@effect/platform-bun"
import { Context, Effect, Layer, Ref } from "effect"
import { HttpServer, HttpServerRequest, HttpServerResponse } from "effect/http"

const PORT = 18_091

export const address = `http://127.0.0.1:${PORT}`

export class Collector extends Context.Service<
  Collector,
  { readonly received: Effect.Effect<ReadonlyArray<string>> }
>()("@effect-oidc/product/e2e/Collector") {
  static readonly layer = Layer.unwrap(
    Effect.gen(function* () {
      const bodies = yield* Ref.make<ReadonlyArray<string>>([])
      const keep = Effect.gen(function* () {
        const request = yield* HttpServerRequest.HttpServerRequest
        const { pathname } = new URL(request.url, address)
        const body = yield* Effect.orDie(request.text)
        yield* Ref.update(bodies, (all) => [...all, `${pathname} ${body}`])

        return HttpServerResponse.empty({ status: 200 })
      })
      return HttpServer.serve(keep).pipe(
        Layer.provide(BunHttpServer.layer({ port: PORT, hostname: "127.0.0.1" })),
        Layer.merge(Layer.succeed(Collector, Collector.of({ received: Ref.get(bodies) }))),
      )
    }),
  )
}
