import { Context, Effect, Layer, Option, Ref } from "effect"
import { HttpRouter, HttpServerRequest, type HttpServerResponse } from "effect/http"

const FORWARDED = ["forwarded", "x-forwarded-for"]

export const WARNING =
  "requests come through a proxy, and none is trusted: nobody's address is known, so one person can lock another out; say how many proxies there are"

const UNSURE =
  "no proxy is trusted: if one is in front, say how many there are, or one person can lock another out"

const isForwarded = ({ headers }: HttpServerRequest.HttpServerRequest): boolean =>
  FORWARDED.some((name) => headers[name] !== undefined)

export class ProxyWatch extends Context.Service<
  ProxyWatch,
  { readonly warning: Effect.Effect<Option.Option<string>> }
>()("@effect-oidc/provider/http/ProxyWatch") {
  static readonly layer = (options: { readonly trustedProxies: number; readonly issuer: string }) =>
    Layer.effect(
      ProxyWatch,
      Effect.gen(function* () {
        const router = yield* HttpRouter.HttpRouter
        const seen = yield* Ref.make(false)
        if (options.trustedProxies > 0) return ProxyWatch.of({ warning: Effect.succeedNone })

        if (options.issuer.startsWith("https:")) yield* Effect.logWarning(UNSURE)

        const note = Effect.gen(function* () {
          const request = yield* HttpServerRequest.HttpServerRequest
          if (!isForwarded(request)) return

          const wasSeen = yield* Ref.getAndSet(seen, true)
          if (!wasSeen) yield* Effect.logWarning(WARNING)
        })

        yield* router.addGlobalMiddleware(
          <E, R>(handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>) =>
            Effect.andThen(note, handler),
        )

        return ProxyWatch.of({
          warning: Effect.map(Ref.get(seen), (isSeen) =>
            isSeen ? Option.some(WARNING) : Option.none(),
          ),
        })
      }),
    )
}
