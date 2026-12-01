import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Logger, Option, Queue } from "effect"
import { HttpRouter, HttpServer, HttpServerResponse } from "effect/http"
import { ProxyWatch, WARNING } from "./ProxyWatch.ts"

const siteWith = Effect.fnUntraced(function* (
  trustedProxies: number,
  issuer = "https://op.example",
) {
  const logs = yield* Queue.unbounded<string>()
  const heard = Logger.make((options) => Queue.offerUnsafe(logs, Logger.formatJson.log(options)))
  const Page = Layer.effectDiscard(
    Effect.gen(function* () {
      const router = yield* HttpRouter.HttpRouter
      const { warning } = yield* ProxyWatch
      const text = Effect.map(warning, (found) =>
        HttpServerResponse.text(Option.getOrElse(found, () => "nothing")),
      )
      yield* router.add("GET", "/", text)
    }),
  )
  const { handler } = HttpRouter.toWebHandler(
    Page.pipe(
      Layer.provide(ProxyWatch.layer({ trustedProxies, issuer })),
      Layer.provide(HttpServer.layerServices),
      Layer.provideMerge(Logger.layer([heard])),
    ),
    { disableLogger: true },
  )

  const asked = Effect.fnUntraced(function* (headers: Readonly<Record<string, string>> = {}) {
    const response = yield* Effect.promise(() =>
      handler(new Request("https://op.example/", { headers })),
    )

    return yield* Effect.promise(() => response.text())
  })

  return { asked, logged: Queue.clear(logs) }
})

const forwarded = { "x-forwarded-for": "192.0.2.1" }

describe("a proxy that nobody trusts", () => {
  it.effect.each([forwarded, { forwarded: "for=192.0.2.1" }])(
    "is warned of when %o arrives, once in the log and from then on when asked",
    Effect.fnUntraced(function* (headers) {
      const site = yield* siteWith(0)
      const before = yield* site.asked()
      yield* site.logged
      const during = yield* site.asked(headers)
      yield* site.asked(headers)
      const after = yield* site.asked()
      const logged = yield* site.logged

      assert.deepStrictEqual([before, during, after], ["nothing", WARNING, WARNING])
      assert.strictEqual(logged.filter((line) => line.includes(WARNING)).length, 1)
    }),
  )

  it.effect("may be there, it says at the start, where the issuer needs one", () =>
    Effect.gen(function* () {
      const site = yield* siteWith(0)
      const local = yield* siteWith(0, "http://localhost:8080")
      yield* site.asked()
      yield* local.asked()
      const logged = yield* site.logged

      assert.isTrue(logged.some((line) => line.includes("no proxy is trusted")))
      assert.deepStrictEqual(yield* local.logged, [])
    }),
  )

  it.effect("is not warned of when proxies are trusted", () =>
    Effect.gen(function* () {
      const site = yield* siteWith(1)
      const text = yield* site.asked(forwarded)

      assert.strictEqual(text, "nothing")
      assert.deepStrictEqual(yield* site.logged, [])
    }),
  )
})
