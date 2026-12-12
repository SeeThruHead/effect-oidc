import { assert, describe, layer } from "@effect/vitest"
import { Context, Effect, Layer, Option, Ref } from "effect"
import { Reply, answer, features, type Call, type Method } from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { BrowserToken, SessionToken } from "../identifier/Ids.ts"
import * as Web from "../testing/Web.ts"
import * as HttpEndpoints from "./HttpEndpoints.ts"
import { HttpOptions } from "./HttpOptions.ts"

class Called extends Context.Service<Called, Ref.Ref<Option.Option<Call>>>()(
  "@effect-oidc/provider/http/test/Called",
) {
  static readonly layer = Layer.effect(Called, Ref.make(Option.none<Call>()))
}

const endpoint = (
  called: Called["Service"],
  name: string,
  methods: ReadonlyArray<Method>,
  changes: { readonly crossOrigin?: true } = {},
) =>
  features({
    name,
    path: `/${name}`,
    methods,
    ...changes,
    handle: (call) =>
      Effect.as(Ref.set(called, Option.some(call)), {
        ...answer(Reply.cases.Document.make({ body: { name }, caching: "Never" })),
        browser: BrowserToken.make("b".repeat(43)),
      }),
  })

const Installed = Layer.effectDiscard(
  Effect.flatMap(Called, (called) =>
    Features.add([
      ...endpoint(called, "open", ["GET", "POST"], { crossOrigin: true }),
      ...endpoint(called, "closed", ["PUT", "DELETE"]),
      ...endpoint(called, "left", ["GET"]),
    ]),
  ),
)

const options = (certificateHeader?: string) =>
  Layer.succeed(HttpOptions, {
    stateCookie: false,
    interactionUrl: (id) => `/interaction/${id}`,
    logoutUrl: (id) => `/logout/${id}`,
    loggedOutPage: () => "",
    errorPage: () => "",
    ...(certificateHeader === undefined ? {} : { certificateHeader }),
  })

const live = (routes: typeof HttpEndpoints.layer, certificateHeader?: string) =>
  Layer.unwrap(
    Effect.map(Effect.context<Called | Features.Features>(), (context) =>
      Web.Web.serving(
        routes.pipe(
          Layer.provide(options(certificateHeader)),
          Layer.provide(Layer.succeedContext(context)),
        ),
      ),
    ),
  ).pipe(
    Layer.provideMerge(Installed),
    Layer.provideMerge(Layer.mergeAll(Called.layer, Features.Features.layer)),
  )

const called = Effect.fnUntraced(function* (path: string, init?: RequestInit) {
  const last = yield* Called
  yield* Ref.set(last, Option.none())
  const seen = yield* Web.send(path, init)

  return { seen, call: yield* Ref.get(last) }
})

const nothing: Call = { method: "GET", parameters: [], proofs: {} }

const session = SessionToken.make("s".repeat(43))

const browser = BrowserToken.make("c".repeat(43))

const form = { "content-type": "application/x-www-form-urlencoded" }

layer(live(HttpEndpoints.layer, "x-client-cert"))("an endpoint over HTTP", (it) => {
  it.effect.each([
    ["nothing", "/open", {}, nothing],
    [
      "a query",
      "/open?a=1&b=2&a=3",
      {},
      {
        ...nothing,
        parameters: [
          ["a", "1"],
          ["b", "2"],
          ["a", "3"],
        ],
      },
    ],
    [
      "a form, and no query",
      "/open?a=1",
      { method: "POST", headers: form, body: "b=2&b=%20" },
      {
        ...nothing,
        method: "POST",
        parameters: [
          ["b", "2"],
          ["b", " "],
        ],
      },
    ],
    [
      "a form that says how it is written",
      "/open",
      {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
        body: "b=2",
      },
      { ...nothing, method: "POST", parameters: [["b", "2"]] },
    ],
    [
      "JSON that says how it is written",
      "/closed",
      {
        method: "PUT",
        headers: { "content-type": "application/json; charset=utf-8" },
        body: '{"a":1}',
      },
      { ...nothing, method: "PUT", body: { a: 1 } },
    ],
    [
      "the query in a get that says it is a form",
      "/open?a=1",
      { headers: form },
      { ...nothing, parameters: [["a", "1"]] },
    ],
    [
      "no query in a post without a form",
      "/open?a=1",
      { method: "POST", headers: { "content-type": "text/plain" }, body: "b=2" },
      { ...nothing, method: "POST" },
    ],
    [
      "no form in a post without one",
      "/open",
      { method: "POST", headers: { "content-type": "text/plain" }, body: "b=2" },
      { ...nothing, method: "POST" },
    ],
    ["nothing in a post of nothing", "/open", { method: "POST" }, { ...nothing, method: "POST" }],
    [
      "JSON",
      "/closed?id=1",
      { method: "PUT", headers: { "content-type": "application/json" }, body: '{"a":1}' },
      { ...nothing, method: "PUT", parameters: [["id", "1"]], body: { a: 1 } },
    ],
    [
      "a credential and proofs",
      "/open",
      { headers: { authorization: "Basic x", dpop: "proof", "x-client-cert": "cert" } },
      { ...nothing, authorization: "Basic x", proofs: { dpop: "proof", certificate: "cert" } },
    ],
    [
      "cookies",
      "/open",
      { headers: { cookie: `__Host-oidc-session=${session}; __Host-oidc-browser=${browser}` } },
      { ...nothing, session, browser },
    ],
    [
      "no cookie that is not one of ours",
      "/open",
      { headers: { cookie: "__Host-oidc-session=x; __Host-oidc-browser=y" } },
      nothing,
    ],
  ] as const)(
    "is called with %s",
    Effect.fn(function* ([, path, init, expected]) {
      const { call, seen } = yield* called(path, { ...init })

      assert.deepStrictEqual(call, Option.some({ ...expected }))
      assert.strictEqual(seen.status, 200)
    }),
  )

  it.effect("answers with its reply and its cookies", () =>
    Effect.gen(function* () {
      const { seen } = yield* called("/left")

      assert.strictEqual(seen.body, '{"name":"left"}')
      assert.match(seen.cookies[0] ?? "", /^__Host-oidc-browser=b/)
    }),
  )

  it.effect("is not called with what cannot be read", () =>
    Effect.gen(function* () {
      const { call, seen } = yield* called("/closed", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: "{",
      })

      assert.deepStrictEqual(call, Option.none())
      assert.strictEqual(seen.status, 400)
      assert.include(seen.body, "invalid_request")
    }),
  )

  it.effect("is called only by its methods", () =>
    Effect.gen(function* () {
      const wrong = yield* called("/closed")
      const right = yield* called("/closed", { method: "DELETE" })

      assert.strictEqual(wrong.seen.status, 404)
      assert.strictEqual(right.seen.status, 200)
    }),
  )

  describe("that is open to other sites", () => {
    it.effect("says so, and what they may send", () =>
      Effect.gen(function* () {
        const { seen } = yield* called("/open")
        const preflight = yield* Web.send("/open", { method: "OPTIONS" })
        const told = (name: string) => preflight.headers.get(name)

        assert.strictEqual(seen.headers.get("access-control-allow-origin"), "*")
        assert.strictEqual(
          seen.headers.get("access-control-expose-headers"),
          "www-authenticate, dpop-nonce",
        )
        assert.strictEqual(preflight.status, 204)
        assert.strictEqual(told("access-control-allow-origin"), "*")
        assert.strictEqual(told("access-control-allow-methods"), "GET, POST")
        assert.strictEqual(
          told("access-control-allow-headers"),
          "authorization, content-type, dpop",
        )
        assert.strictEqual(told("access-control-max-age"), "86400")
      }),
    )

    it.effect("is the only kind that does", () =>
      Effect.gen(function* () {
        const { seen } = yield* called("/left")
        const preflight = yield* Web.send("/left", { method: "OPTIONS" })

        assert.isNull(seen.headers.get("access-control-allow-origin"))
        assert.strictEqual(preflight.status, 404)
      }),
    )
  })
})

layer(live(HttpEndpoints.layerExcept(["left"])))("where an endpoint is left out", (it) => {
  it.effect("it is not served, and the others are", () =>
    Effect.gen(function* () {
      const { seen } = yield* called("/left")
      const { seen: open } = yield* called("/open")

      assert.deepStrictEqual([seen.status, open.status], [404, 200])
    }),
  )

  it.effect("and no header is named for certificates, none is believed", () =>
    Effect.gen(function* () {
      const { call } = yield* called("/open", { headers: { "x-client-cert": "cert" } })

      assert.deepStrictEqual(call, Option.some(nothing))
    }),
  )
})
