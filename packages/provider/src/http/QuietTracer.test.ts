import { assert, describe, it } from "@effect/vitest"
import { Cause, Context, Effect, Exit, Layer, Option, Predicate, Schema, Tracer } from "effect"
import { HttpRouter, HttpServer } from "effect/http"
import * as NotFound from "./NotFound.ts"
import * as QuietTracer from "./QuietTracer.ts"

const SECRET = "canary"

class Broken extends Schema.TaggedError<Broken, { readonly brand: unique symbol }>()("Broken", {
  told: Schema.String,
}) {}

const native = Tracer.make({ span: (options) => new Tracer.NativeSpan(options) })

const quiet = QuietTracer.quiet(native)

const spanOf = (kind: Tracer.SpanKind) =>
  quiet.span({
    name: "a span",
    parent: Option.none(),
    annotations: Context.empty(),
    links: [],
    startTime: 0n,
    kind,
    root: true,
    sampled: true,
  })

const endedWith = (exit: Exit.Exit<unknown, unknown>) => {
  const span = spanOf("internal")
  span.end(1n, exit)

  return Predicate.isTagged(span.status, "Ended") ? span.status.exit : undefined
}

const nameIn = (exit: Exit.Exit<unknown, unknown> | undefined) =>
  exit === undefined ? undefined : Option.getOrUndefined(Exit.findErrorOption(exit))

const isFailed = Schema.is(QuietTracer.SpanFailed)

describe("a quiet span", () => {
  it("has only the attributes on the list", () => {
    const span = spanOf("server")
    span.attribute("url.full", SECRET)
    span.attribute("url.query", SECRET)
    span.attribute("anything", SECRET)
    span.attribute("url.path", "/interaction/REDACTED")
    span.attribute("http.response.status_code", 200)

    assert.deepStrictEqual(
      [...span.attributes],
      [
        ["url.path", "/interaction/REDACTED"],
        ["http.response.status_code", 200],
      ],
    )
  })

  it("that calls an app does not say the path", () => {
    const span = spanOf("client")
    span.attribute("url.path", SECRET)
    span.attribute("server.address", "app.example")

    assert.deepStrictEqual([...span.attributes], [["server.address", "app.example"]])
  })

  it("is the same span otherwise", () => {
    const span = spanOf("server")
    const other = spanOf("server")
    span.addLinks([{ span: other, attributes: { told: SECRET } }])
    span.event("started", 1n, { told: SECRET, client: "web" })
    span.event("ended", 2n)

    assert.strictEqual(span.name, "a span")
    assert.strictEqual(span.kind, "server")
    assert.isTrue(span.sampled)
    assert.isTrue(Option.isNone(span.parent))
    assert.match(span.spanId, /^[0-9a-f]{16}$/)
    assert.match(span.traceId, /^[0-9a-f]{32}$/)
    assert.deepStrictEqual(span.annotations, Context.empty())
    assert.deepStrictEqual(
      span.links.map(({ attributes }) => attributes),
      [{}],
    )
    assert.strictEqual(span._tag, "Span")
  })

  it("says the name of an error and no more", () => {
    const named = nameIn(endedWith(Exit.fail(new Broken({ told: SECRET }))))
    const unnamed = nameIn(endedWith(Exit.fail(SECRET)))
    const died = nameIn(endedWith(Exit.die(new Error(SECRET))))
    const empty = nameIn(endedWith(Exit.failCause(Cause.empty)))
    const messages = [named, unnamed, died, empty].map((error) =>
      isFailed(error) ? error.message : "other",
    )

    assert.deepStrictEqual(messages, ["Broken", "Unknown", "Die", "Unknown"])
  })

  it("passes on that it went well, or was interrupted", () => {
    const interrupted = Exit.interrupt()

    assert.deepStrictEqual(endedWith(Exit.succeed(1)), Exit.succeed(1))
    assert.strictEqual(endedWith(interrupted), interrupted)
  })

  it.effect("is what the layer gives instead of any other", () =>
    Effect.gen(function* () {
      const span = yield* Effect.currentSpan.pipe(
        Effect.tap(Effect.annotateCurrentSpan({ told: SECRET, client: "web" })),
        Effect.withSpan("inside"),
      )

      assert.deepStrictEqual(span.attributes.get("client"), "web")
      assert.isFalse(span.attributes.has("told"))
    }).pipe(
      Effect.provide(QuietTracer.layer.pipe(Layer.provide(Layer.succeed(Tracer.Tracer, native)))),
    ),
  )
})

describe("an address that is not there", () => {
  it.effect("is answered with that", () =>
    Effect.gen(function* () {
      const { handler } = HttpRouter.toWebHandler(
        NotFound.layer.pipe(Layer.provide(HttpServer.layerServices)),
        { disableLogger: true },
      )
      const request = new Request("https://op.example/nothing/here")
      const response = yield* Effect.promise(() => handler(request))

      assert.strictEqual(response.status, 404)
    }),
  )
})
