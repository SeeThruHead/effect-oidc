import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Records } from "@effect-oidc/provider/storage/Records"
import { PUSHED } from "@effect-oidc/provider/authorization/RequestResolution"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as PushedRequests from "@effect-oidc/provider/pushed-requests/PushedRequests"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer, Option, Schema } from "effect"
import { TestClock } from "effect/testing"
import { Site, visitor, type Visitor } from "../support/Browser.ts"
import { basic, codeIn, exchange, interactionOf, tokensIn, web } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"

const decodePushed = Schema.decodeUnknownEffect(
  Schema.Struct({ request_uri: Schema.String, expires_in: Schema.Finite }),
)

const request = {
  response_type: "code",
  scope: "openid",
  redirect_uri: Provider.callback,
  state: "pushed-state",
}

const push = (
  by: Visitor,
  changes: Readonly<Record<string, string>> = {},
  headers: Record<string, string> = web,
) => by.post("/par", { ...request, ...changes }, headers)

const pushed = Effect.fnUntraced(function* (by: Visitor) {
  const reply = yield* push(by)

  return yield* decodePushed(reply.json)
})

const authorize = (by: Visitor, uri: string, changes: Record<string, string> = {}) =>
  by.get(
    `/authorize?${new URLSearchParams({ client_id: "web", request_uri: uri, ...changes }).toString()}`,
  )

const Stored = Schema.Struct({ parameters: Schema.Record(Schema.String, Schema.String) })

const storedFor = Effect.fnUntraced(function* (uri: string) {
  const records = yield* Records
  const secrets = yield* Secrets
  const key = yield* secrets.hash(uri.slice(PUSHED.length))
  const found = yield* records.find({ table: "pushed-requests", key })

  return yield* Schema.decodeUnknownEffect(Stored)(Option.getOrThrow(found).value)
})

const siteWith = (options?: PushedRequests.Options, changes: Provider.Options = {}) =>
  Site.layer.pipe(
    Layer.provideMerge(
      PushedRequests.layer(options).pipe(Layer.provideMerge(Provider.layer(changes))),
    ),
  )

layer(siteWith())("a pushed request", (it) => {
  it.effect("is used once, with nothing from the browser", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { expires_in, request_uri } = yield* pushed(ada)
      const asked = yield* authorize(ada, request_uri, { scope: "openid email", state: "forged" })
      const reply = yield* ada.post(`${interactionOf(asked)}/sign-in`, {
        username: "ada",
        password: "right",
      })
      const answered = yield* exchange(ada, codeIn(reply))
      const { scope } = yield* tokensIn(answered.json)
      const again = yield* authorize(ada, request_uri)

      assert.strictEqual(expires_in, 60)
      assert.match(request_uri, /^urn:ietf:params:oauth:request_uri:[\w-]{43}$/)
      assert.strictEqual(reply.location.searchParams.get("state"), "pushed-state")
      assert.strictEqual(scope, "openid")
      assert.strictEqual(again.status, 400)
    }),
  )

  it.effect("can be opened again until somebody finishes, and then it is spent for all", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const grace = yield* visitor
      const { request_uri } = yield* pushed(ada)
      const first = yield* authorize(ada, request_uri)
      const again = yield* authorize(ada, request_uri)
      const elsewhere = yield* authorize(grace, request_uri)
      const credentials = { username: "ada", password: "right" }
      yield* TestClock.adjust("5 minutes")
      const done = yield* ada.post(`${interactionOf(again)}/sign-in`, credentials)
      const late = yield* ada.post(`${interactionOf(first)}/sign-in`, credentials)
      const other = yield* grace.post(`${interactionOf(elsewhere)}/sign-in`, credentials)

      assert.notStrictEqual(codeIn(done), "")
      assert.deepStrictEqual(
        [late, other].map((reply) => reply.location.searchParams.get("error")),
        ["invalid_request_uri", "invalid_request_uri"],
      )
    }),
  )

  it.effect("cannot be named by an app that asks directly", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const secrets = yield* Secrets
      const { request_uri } = yield* pushed(ada)
      const key = yield* secrets.hash(request_uri.slice(PUSHED.length))
      const parameters = { ...request, client_id: "web", "effect-oidc:pushed": key }
      const asked = yield* ada.get(`/authorize?${new URLSearchParams(parameters).toString()}`)
      yield* ada.post(`${interactionOf(asked)}/sign-in`, { username: "ada", password: "right" })
      const reply = yield* authorize(ada, request_uri)

      assert.notStrictEqual(codeIn(reply), "")
    }),
  )

  it.effect("lasts a minute, and only for the client that pushed it", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const first = yield* pushed(ada)
      const other = yield* authorize(ada, first.request_uri, { client_id: "other" })
      const second = yield* pushed(ada)
      yield* TestClock.adjust("60 seconds")
      const late = yield* authorize(ada, second.request_uri)
      const unknown = yield* authorize(ada, "urn:ietf:params:oauth:request_uri:nothing", {
        redirect_uri: Provider.callback,
      })

      assert.deepStrictEqual([other.status, late.status], [400, 400])
      assert.strictEqual(unknown.location.searchParams.get("error"), "invalid_request_uri")
    }),
  )

  describe("is checked as it is pushed", () => {
    it.effect.each([
      [{ redirect_uri: "https://evil.example/cb" }, "invalid_request"],
      [{ response_type: "nothing" }, "unsupported_response_type"],
      [{ request_uri: "urn:x" }, "invalid_request"],
      [{ request: "a.b.c" }, "invalid_request_object"],
      [{ response_mode: "pigeon" }, "invalid_request"],
      [{ prompt: "none login" }, "invalid_request"],
    ] as const)(
      "%o is refused as %s",
      Effect.fnUntraced(function* ([changes, code]) {
        const ada = yield* visitor
        const reply = yield* push(ada, changes)

        assert.strictEqual(reply.status, 400)
        assert.include(reply.json, { error: code })
      }),
    )

    it.effect("and only for a client that proves who it is", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const wrong = yield* push(ada, {}, basic("web", "wrong"))
        const nobody = yield* push(ada, {}, {})

        assert.deepStrictEqual([wrong.status, nobody.status], [401, 401])
      }),
    )

    it.effect("and a secret sent in the body is not kept", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* push(ada, { client_id: "posted", client_secret: Provider.secret }, {})
        const { request_uri } = yield* decodePushed(reply.json)
        const stored = yield* storedFor(request_uri)

        assert.strictEqual(reply.status, 201)
        assert.deepStrictEqual(stored.parameters, { ...request, client_id: "posted" })
      }),
    )
  })

  it.effect("is optional unless the provider or the client says otherwise", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const plain = yield* ada.get(
        `/authorize?${new URLSearchParams({ ...request, client_id: "web" }).toString()}`,
      )
      const discovery = yield* ada.get("/.well-known/openid-configuration")

      assert.match(interactionOf(plain), /^\/interaction\//)
      assert.deepInclude(discovery.json, {
        pushed_authorization_request_endpoint: `${Provider.issuer}/par`,
        require_pushed_authorization_requests: false,
      })
    }),
  )
})

const Careful = Layer.unwrap(
  Effect.map(
    Provider.webClient("web", Provider.secret, {
      metadata: { require_pushed_authorization_requests: true },
    }),
    (client) => ClientRegistry.layerStatic([client]),
  ),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const direct = `/authorize?${new URLSearchParams({ ...request, client_id: "web" }).toString()}`

layer(siteWith({}, { registry: Careful }))("a client that always pushes", (it) => {
  it.effect("cannot be asked for directly", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.get(direct)
      const { request_uri } = yield* pushed(ada)
      const asked = yield* authorize(ada, request_uri)

      assert.strictEqual(reply.location.searchParams.get("error"), "invalid_request")
      assert.match(interactionOf(asked), /^\/interaction\//)
    }),
  )
})

layer(siteWith({ required: true }))("a provider that always wants a push", (it) => {
  it.effect("refuses a direct request from any client", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.get(direct)
      const discovery = yield* ada.get("/.well-known/openid-configuration")

      assert.strictEqual(reply.location.searchParams.get("error"), "invalid_request")
      assert.include(discovery.json, { require_pushed_authorization_requests: true })
    }),
  )
})
