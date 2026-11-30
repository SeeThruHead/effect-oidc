import * as Endpoint from "@effect-oidc/core/Endpoint"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { Site, visitor } from "../support/Browser.ts"
import { signIn } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"

const extension = (
  name: string,
  answer: Endpoint.Answer,
): Parameters<typeof Endpoint.install>[0] => ({
  name,
  path: `/${name}`,
  methods: ["POST"],
  handle: () => Effect.succeed(answer),
})

const Extensions = Layer.effectDiscard(
  Effect.gen(function* () {
    yield* Endpoint.install(
      extension("make", Endpoint.answer({ _tag: "Created", body: { made: true } })),
    )
    yield* Endpoint.install(extension("quiet", Endpoint.answer({ _tag: "Empty" })))
    yield* Endpoint.install(
      extension("leave", { reply: { _tag: "Empty" }, session: { _tag: "End" } }),
    )
  }),
)

const Installed = Site.layerWith({ stateCookie: false }).pipe(
  Layer.provide(Extensions),
  Layer.provideMerge(Provider.layer()),
)

layer(Installed)("an endpoint installed by an extension", (it) => {
  it.effect("is served by the adapter", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const made = yield* ada.post("/make", {})
      const quiet = yield* ada.post("/quiet", {})

      assert.strictEqual(made.status, 201)
      assert.deepStrictEqual(made.json, { made: true })
      assert.strictEqual(quiet.status, 200)
      assert.strictEqual(quiet.body, "")
    }),
  )

  it.effect("gets no parameters from a post without a form", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.send("/quiet", { method: "POST" })

      assert.strictEqual(reply.status, 200)
    }),
  )

  it.effect("is closed to other origins unless it says so", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const token = yield* ada.post("/token", {})
      const preflight = yield* ada.send("/userinfo", { method: "OPTIONS" })
      const quiet = yield* ada.post("/quiet", {})
      const authorize = yield* ada.get("/authorize")

      assert.strictEqual(token.headers.get("access-control-allow-origin"), "*")
      assert.strictEqual(preflight.status, 204)
      assert.strictEqual(preflight.headers.get("access-control-allow-methods"), "GET, POST")
      assert.isNull(quiet.headers.get("access-control-allow-origin"))
      assert.isNull(authorize.headers.get("access-control-allow-origin"))
      assert.isNull(preflight.headers.get("access-control-allow-credentials"))
    }),
  )

  it.effect("can end the browser's session", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* signIn(ada)
      yield* ada.post("/leave", {})
      const cookies = yield* ada.cookies

      assert.notProperty(cookies, "__Host-oidc-state")
      assert.notProperty(cookies, "__Host-oidc-session")
      assert.property(cookies, "__Host-oidc-browser")
    }),
  )
})
