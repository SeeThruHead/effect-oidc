import { BunHttpServer } from "@effect/platform-bun"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Ref, Schedule, Schema } from "effect"
import { HttpServer, HttpServerRequest, HttpServerResponse } from "effect/http"
import { NetAddress } from "effect/net"
import { TestClock } from "effect/testing"
import * as Rising from "./Rising.ts"

class Down extends Schema.TaggedError<Down, { readonly brand: unique symbol }>()("Down", {
  isLasting: Schema.Boolean,
}) {}

const ready: Rising.Site = Effect.succeed(HttpServerResponse.text("ready"))

const asked = (site: Rising.Site) =>
  site.pipe(
    Effect.provideService(
      HttpServerRequest.HttpServerRequest,
      HttpServerRequest.fromWeb(new Request("https://op.example/")),
    ),
    Effect.scoped,
    Effect.map(({ headers, status }) => [status, headers["retry-after"]]),
  )

const isLasting = (error: Down): boolean => error.isLasting

const settled = TestClock.withLive(Effect.sleep("5 millis"))

describe("a server that cannot start yet", () => {
  it.effect("answers that it is starting, tries again, and then works", () =>
    Effect.gen(function* () {
      const tries = yield* Ref.make(0)
      const open = yield* Ref.make(0)
      const opened = Effect.acquireRelease(
        Ref.update(open, (count) => count + 1),
        () => Ref.update(open, (count) => count - 1),
      )
      const site = Effect.gen(function* () {
        yield* opened
        const tried = yield* Ref.updateAndGet(tries, (count) => count + 1)
        if (tried < 3) return yield* new Down({ isLasting: false })
      }).pipe(Effect.as(ready))
      const { answer } = yield* Rising.make({ site, isLasting })
      yield* settled
      const first = yield* asked(answer)
      yield* TestClock.adjust("5 seconds")
      yield* settled
      const second = yield* asked(answer)
      yield* TestClock.adjust("5 seconds")
      yield* settled
      const third = yield* asked(answer)

      assert.deepStrictEqual(
        [first, second, third],
        [
          [503, "5"],
          [503, "5"],
          [200, undefined],
        ],
      )
      assert.deepStrictEqual([yield* Ref.get(tries), yield* Ref.get(open)], [3, 1])
    }),
  )

  it.effect("stops when it never will", () =>
    Effect.gen(function* () {
      const site = Effect.fail(new Down({ isLasting: true }))
      const { answer, failed } = yield* Rising.make({ site, isLasting })
      const error = yield* Effect.flip(failed)

      assert.strictEqual(error._tag, "Down")
      assert.deepStrictEqual(yield* asked(answer), [503, "5"])
    }),
  )

  it.effect("stops listening when it never will", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        Rising.serve({ site: Effect.fail(new Down({ isLasting: true })), isLasting }),
      )

      assert.strictEqual(error._tag, "Down")
    }).pipe(
      Effect.provideService(
        HttpServer.HttpServer,
        HttpServer.make({
          address: NetAddress.unixPathAddress("test"),
          serve: () => Effect.void,
        }),
      ),
    ),
  )

  it.live("listens all the while", () =>
    Effect.gen(function* () {
      const { address } = yield* HttpServer.HttpServer
      const running = yield* Rising.serve({
        site: Effect.fail(new Down({ isLasting: false })),
        isLasting,
      }).pipe(Effect.forkChild)
      const reply = yield* Effect.promise(() =>
        Bun.fetch(HttpServer.formatAddress(address).replace("0.0.0.0", "127.0.0.1")),
      ).pipe(Effect.retry({ times: 20, schedule: Schedule.spaced("20 millis") }))
      yield* Fiber.interrupt(running)

      assert.strictEqual(reply.status, 503)
    }).pipe(Effect.provide(BunHttpServer.layer({ port: 0, hostname: "127.0.0.1" }))),
  )
})
