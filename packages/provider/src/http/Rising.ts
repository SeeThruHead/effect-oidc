import { Deferred, Effect, Exit, Option, Ref, Schedule, Scope } from "effect"
import {
  HttpMiddleware,
  HttpServer,
  HttpServerResponse,
  type HttpServerError,
  type HttpServerRequest,
} from "effect/http"

const RETRY_SECONDS = 5

const notYet = HttpServerResponse.text("starting", {
  status: 503,
  headers: { "cache-control": "no-store", "retry-after": String(RETRY_SECONDS) },
})

export type Site = Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  HttpServerError.HttpServerError,
  HttpServerRequest.HttpServerRequest | Scope.Scope
>

export type Options<E, R> = {
  readonly site: Effect.Effect<Site, E, R>
  readonly isLasting: (error: E) => boolean
}

const raised = Effect.fnUntraced(function* <E, R>(site: Effect.Effect<Site, E, R>) {
  const parent = yield* Effect.scope
  const own = yield* Scope.fork(parent)

  return yield* site.pipe(
    Scope.provide(own),
    Effect.onError((cause) => Scope.close(own, Exit.failCause(cause))),
  )
})

export const make = Effect.fnUntraced(function* <E, R>({ isLasting, site }: Options<E, R>) {
  const current = yield* Ref.make(Option.none<Site>())
  const failed = yield* Deferred.make<never, E>()

  yield* raised(site).pipe(
    Effect.tapError((error) =>
      isLasting(error) ? Effect.void : Effect.logError("cannot start yet", error),
    ),
    Effect.retry({
      while: (error) => !isLasting(error),
      schedule: Schedule.spaced(`${RETRY_SECONDS} seconds`),
    }),
    Effect.flatMap((ready) => Ref.set(current, Option.some(ready))),
    Effect.catchCause((cause) => Deferred.failCause(failed, cause)),
    Effect.forkScoped,
  )

  const answer: Site = Effect.flatMap(Ref.get(current), (found) =>
    Option.getOrElse(found, () => Effect.succeed(notYet)),
  )

  return { answer, failed: Deferred.await(failed) }
})

export const serve = Effect.fnUntraced(function* <E, R>(options: Options<E, R>) {
  const { answer, failed } = yield* make(options)
  yield* HttpServer.serveEffect(answer, HttpMiddleware.logger)

  return yield* failed
})
