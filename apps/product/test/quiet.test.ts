import { BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Array, Context, Effect, Exit, Layer, Logger, Queue, Tracer } from "effect"
import { HttpRouter, HttpServer } from "effect/http"
import * as Quiet from "@effect-oidc/provider/http/QuietTracer"
import * as Server from "../src/app/Server.ts"
import { Settings } from "../src/app/Settings.ts"
import * as Product from "./Product.ts"

const SECRET = "canary-canary-canary-canary-canary-canary-1"

const textOf = (value: unknown): string =>
  Bun.inspect(value, { depth: 12, colors: false, sorted: true })

class Heard extends Context.Service<
  Heard,
  { readonly logs: Queue.Queue<string>; readonly spans: Queue.Queue<string> }
>()("@effect-oidc/product/test/Heard") {
  static readonly layer = Layer.effect(
    Heard,
    Effect.gen(function* () {
      const logs = yield* Queue.unbounded<string>()
      const spans = yield* Queue.unbounded<string>()

      return Heard.of({ logs, spans })
    }),
  )
}

const listening = (spans: Queue.Queue<string>) => {
  const note = (what: unknown) => Queue.offerUnsafe(spans, textOf(what))

  return Tracer.make({
    span: (options) => {
      const inner = new Tracer.NativeSpan(options)
      note(options.name)

      return {
        _tag: "Span",
        name: inner.name,
        spanId: inner.spanId,
        traceId: inner.traceId,
        parent: inner.parent,
        annotations: inner.annotations,
        status: inner.status,
        attributes: inner.attributes,
        links: inner.links,
        sampled: true,
        kind: inner.kind,
        end: (time, exit) => {
          note(Exit.isFailure(exit) ? exit.cause : exit._tag)
          inner.end(time, exit)
        },
        attribute: (key, value) => {
          note([key, value])
          inner.attribute(key, value)
        },
        event: (name, time, attributes) => {
          note([name, attributes])
          inner.event(name, time, attributes)
        },
        addLinks: (links) => inner.addLinks(links),
      }
    },
  })
}

class Site extends Context.Service<
  Site,
  { readonly send: (path: string, init?: RequestInit) => Effect.Effect<number> }
>()("@effect-oidc/product/test/QuietSite") {
  static readonly layer = Layer.effect(
    Site,
    Effect.gen(function* () {
      const settings = yield* Settings
      const { logs, spans } = yield* Heard
      const heard = Logger.make((options) =>
        Queue.offerUnsafe(logs, textOf(Logger.formatStructured.log(options))),
      )
      const { handler } = HttpRouter.toWebHandler(
        Server.layer.pipe(
          Layer.provide(Layer.succeed(Settings, settings)),
          Layer.provide(BunServices.layer),
          Layer.provide(HttpServer.layerServices),
          Layer.provideMerge(Logger.layer([heard])),
          Layer.provideMerge(
            Quiet.layer.pipe(Layer.provide(Layer.succeed(Tracer.Tracer, listening(spans)))),
          ),
        ),
      )

      return Site.of({
        send: Effect.fnUntraced(function* (path, init) {
          const request = new Request(`${Product.origin}${path}`, init)
          const response = yield* Effect.promise(() => handler(request))

          return response.status
        }),
      })
    }),
  )
}

const Live = Site.layer.pipe(
  Layer.provideMerge(Heard.layer),
  Layer.provideMerge(Product.layerWith({ OIDC_OPEN_SIGN_UP: "true", OIDC_PASSWORDS: "true" })),
)

const paths = [
  `/link/${SECRET}`,
  `/link/${SECRET}/more`,
  `/sign-up/${SECRET}`,
  `/interaction/${SECRET}`,
  `/interaction/${SECRET}/passkey`,
  `/logout/${SECRET}`,
  `/authorize?client_id=x&state=${SECRET}&request_uri=urn:ietf:params:oauth:request_uri:${SECRET}`,
  `/authorize?${SECRET}`,
  `/end-session?id_token_hint=${SECRET}`,
  `/device?user_code=${SECRET}`,
  `/userinfo?access_token=${SECRET}`,
  `/nothing/${SECRET}`,
  `/${SECRET}`,
]

layer(Live, { excludeTestServices: true })("what the server writes down", (it) => {
  it.effect.each(paths)(
    "has nothing secret of the address %s",
    Effect.fnUntraced(function* (path) {
      const site = yield* Site
      const { logs, spans } = yield* Heard
      yield* Queue.clear(logs)
      yield* Queue.clear(spans)
      yield* Effect.forEach(["GET", "POST"], (method) => site.send(path, { method }))
      const written = yield* Queue.clear(logs)
      const traced = yield* Queue.clear(spans)
      const leaks = [...written, ...traced].filter((line) => line.includes(SECRET))

      assert.isNotEmpty(written)
      assert.isNotEmpty(traced)
      assert.deepStrictEqual(leaks, [])
    }),
  )

  it.effect("says which page it was, and how it went", () =>
    Effect.gen(function* () {
      const site = yield* Site
      const { logs, spans } = yield* Heard
      yield* Queue.clear(logs)
      yield* Queue.clear(spans)
      yield* site.send(`/interaction/${SECRET}`)
      const written = Array.join(yield* Queue.clear(logs), "\n")
      const traced = Array.join(yield* Queue.clear(spans), "\n")

      assert.include(written, "/interaction/REDACTED")
      assert.include(traced, "/interaction/REDACTED")
      assert.include(traced, "410")
      assert.notInclude(traced, "url.full")
      assert.notInclude(traced, "url.query")
    }),
  )
})
