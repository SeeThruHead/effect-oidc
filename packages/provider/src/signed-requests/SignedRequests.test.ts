import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Duration, Effect, Layer, type Schema } from "effect"
import { TestClock } from "effect/testing"
import { RequestResolution } from "../authorization/RequestResolution.ts"
import type { Client } from "../client/Client.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import { ClientKeys } from "../client-documents/ClientKeys.ts"
import { Parameters as Given } from "../endpoint/Parameters.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { keyPair, signed } from "../testing/Keys.ts"
import * as Receiver from "../testing/Receiver.ts"
import { callback, clientWith, issuer } from "../testing/Samples.ts"
import { SignedRequests, type Options } from "./SignedRequests.ts"

const live = (options?: Options) =>
  SignedRequests.layer(options).pipe(
    Layer.provide(ClientKeys.layer),
    Layer.provide(ClientDocuments.layer),
    Layer.provideMerge(Receiver.layer),
    Layer.provideMerge(Foundation.layer()),
    Layer.provideMerge(BunCrypto.layer),
  )

const at = "https://app.example/request"

const holder = Effect.fnUntraced(function* (metadata: Schema.JsonObject = {}) {
  const { jwks, signing } = yield* keyPair("k")
  const client = clientWith({
    metadata: Object.fromEntries([["jwks", jwks], ...Object.entries(metadata)]),
  })

  return { client, signing }
})

const resolved = Effect.fnUntraced(function* (
  client: Client,
  given: Readonly<Record<string, string>>,
) {
  const step = yield* Installed.entry(RequestResolution, "request_object")
  const parameters = Given.make({ ...given })
  const made = yield* step(client, parameters, parameters)

  return Object.fromEntries(Object.entries(made))
})

const refusal = (client: Client, given: Readonly<Record<string, string>>) =>
  Effect.map(Effect.flip(resolved(client, given)), ({ _tag }) => _tag)

const fine = { client_id: "web", redirect_uri: callback }

const asked = Effect.fnUntraced(function* (
  claims: Schema.JsonObject,
  given: Readonly<Record<string, string>> = { client_id: "web" },
  header: { readonly typ?: string } = {},
) {
  const { client, signing } = yield* holder()
  const request = yield* signed(signing, claims, header)

  return { client, given: { ...given, request } }
})

const resolvedWith = Effect.fnUntraced(function* (...each: Parameters<typeof asked>) {
  const { client, given } = yield* asked(...each)

  return yield* resolved(client, given)
})

const refusedWith = Effect.fnUntraced(function* (...each: Parameters<typeof asked>) {
  const { client, given } = yield* asked(...each)

  return yield* refusal(client, given)
})

layer(live())("a request that is signed", (it) => {
  it.effect("is what was signed, over what was not", () =>
    Effect.gen(function* () {
      const made = yield* resolvedWith(
        {
          ...fine,
          iss: "web",
          aud: issuer,
          exp: 60,
          nbf: 0,
          iat: 0,
          jti: "j",
          scope: "openid",
          max_age: 100,
          claims: { userinfo: { name: null } },
          resource: ["https://a.example", "https://b.example"],
        },
        { client_id: "web", scope: "email", state: "s" },
      )

      assert.deepStrictEqual(made, {
        ...fine,
        scope: "openid",
        state: "s",
        max_age: "100",
        claims: '{"userinfo":{"name":null}}',
        resource: "https://a.example https://b.example",
      })
    }),
  )

  it.effect("has its lists as they are, but for those that may be given more than once", () =>
    Effect.gen(function* () {
      const made = yield* resolvedWith({ ...fine, other: ["a", "b"], resource: [1] })

      assert.deepInclude(made, { other: '["a","b"]', resource: "[1]" })
    }),
  )

  it.effect("may be at an address the app registered", () =>
    Effect.gen(function* () {
      const { client, signing } = yield* holder({ request_uris: [at, "http://plain.example"] })
      const token = yield* signed(signing, { ...fine, state: "signed" })
      yield* Receiver.publish(at, `  ${token}\n`)
      const made = yield* resolved(client, { client_id: "web", request_uri: at })
      const tags = yield* Effect.all([
        refusal(client, { request_uri: `${at}/other` }),
        refusal(client, { request_uri: "http://plain.example" }),
        refusal(clientWith(), { request_uri: at }),
        refusal(clientWith({ metadata: { request_uris: 1 } }), { request_uri: at }),
      ])

      assert.deepStrictEqual(made, { ...fine, state: "signed" })
      tags.map((tag) => assert.strictEqual(tag, "InvalidRequestUri"))
    }),
  )

  it.effect("is left to others when it was pushed, and not needed when there is none", () =>
    Effect.gen(function* () {
      const given = { request_uri: "urn:ietf:params:oauth:request_uri:x", a: "1" }

      assert.deepStrictEqual(yield* resolved(clientWith(), given), given)
      assert.deepStrictEqual(yield* resolved(clientWith(), { a: "1" }), { a: "1" })
    }),
  )

  describe("is refused", () => {
    it.effect.each([
      ["by another", { iss: "another" }],
      ["for another app", { client_id: "another" }],
      ["to another", { aud: "https://elsewhere.example" }],
      ["when it has run out", { exp: 0 }],
      ["when it starts later", { nbf: 11 }],
      ["when it holds another", { request: "x" }],
      ["when it points to another", { request_uri: "x" }],
      ["when it asks for another response", { response_type: "token" }],
    ] as const)(
      "%s",
      Effect.fn(function* ([, changes]) {
        const tag = yield* refusedWith({ ...fine, ...changes }, { response_type: "code" })

        assert.strictEqual(tag, "InvalidRequestObject")
      }),
    )

    it.effect.each([
      ["to us among others", { aud: [issuer, "https://elsewhere.example"] }],
      ["that starts in ten seconds", { nbf: 10 }],
      ["that runs out in a second", { exp: 1 }],
    ] as const)(
      "but not when it is one %s",
      Effect.fn(function* ([, changes]) {
        assert.deepInclude(yield* resolvedWith({ ...fine, ...changes }), { redirect_uri: callback })
      }),
    )

    it.effect("when it comes two ways, is no token or is signed by another", () =>
      Effect.gen(function* () {
        const { client, signing } = yield* holder()
        const own = yield* signed(signing, fine)
        const stranger = yield* keyPair("k")
        const forged = yield* signed(stranger.signing, fine)
        const tags = yield* Effect.all([
          refusal(client, { request: "x", request_uri: at }),
          refusal(client, { request: own, request_uri: at }),
          refusal(client, { request: "x" }),
          refusal(client, { request: forged }),
        ])

        tags.map((tag) => assert.strictEqual(tag, "InvalidRequestObject"))
      }),
    )

    it.effect("in another algorithm than the app registered", () =>
      Effect.gen(function* () {
        const { client, signing } = yield* holder({ request_object_signing_alg: "EdDSA" })
        const same = yield* holder({ request_object_signing_alg: "ES256" })
        const request = yield* signed(signing, fine)
        const other = yield* signed(same.signing, fine)

        assert.strictEqual(yield* refusal(client, { request }), "InvalidRequestObject")
        assert.deepInclude(yield* resolved(same.client, { request: other }), fine)
      }),
    )
  })

  it.effect("is needed of an app that says so", () =>
    Effect.gen(function* () {
      const { client, signing } = yield* holder({ require_signed_request_object: true })
      const request = yield* signed(signing, fine)

      assert.strictEqual(yield* refusal(client, { a: "1" }), "InvalidRequest")
      assert.deepInclude(yield* resolved(client, { request }), fine)
    }),
  )

  it.effect("is announced", () =>
    Effect.gen(function* () {
      const told = yield* Installed.announced("request_object")

      assert.deepInclude(told, {
        request_parameter_supported: true,
        request_uri_parameter_supported: true,
        require_request_uri_registration: true,
        require_signed_request_object: false,
      })
      assert.include(told["request_object_signing_alg_values_supported"], "ES256")
    }),
  )
})

layer(live({ outside: "Ignored" }))("where only what was signed counts", (it) => {
  it.effect("nothing else is kept", () =>
    Effect.gen(function* () {
      const made = yield* resolvedWith(fine, { client_id: "web", scope: "email" })

      assert.deepStrictEqual(made, fine)
    }),
  )

  it.effect("it must say whose it is, be about nobody, and be of its type", () =>
    Effect.gen(function* () {
      const given = { client_id: "web" }
      const tags = yield* Effect.all([
        refusedWith({ redirect_uri: callback }, given),
        refusedWith({ ...fine, sub: "web" }, given),
        refusedWith(fine, given, { typ: "at+jwt" }),
      ])
      const good = yield* Effect.all([
        resolvedWith({ ...fine, sub: "somebody" }, given),
        resolvedWith(fine, given, { typ: "oauth-authz-req+jwt" }),
        resolvedWith(fine, given, { typ: "jwt" }),
      ])

      tags.map((tag) => assert.strictEqual(tag, "InvalidRequestObject"))
      good.map((made) => assert.deepInclude(made, { redirect_uri: callback }))
    }),
  )
})

layer(live({ longest: Duration.minutes(1), required: true, algorithms: ["ES256"] }))(
  "where a request may not live long",
  (it) => {
    const short = { ...fine, aud: issuer, nbf: 0, exp: 60 }

    it.effect("it must say how long it lives", () =>
      Effect.gen(function* () {
        const { aud, exp, nbf, ...bare } = short
        const tags = yield* Effect.all([
          refusedWith({ ...bare, exp, nbf }),
          refusedWith({ ...bare, aud, nbf }),
          refusedWith({ ...bare, aud, exp }),
          refusedWith({ ...short, exp: 61 }),
        ])

        tags.map((tag) => assert.strictEqual(tag, "InvalidRequestObject"))
        assert.deepInclude(yield* resolvedWith(short), { redirect_uri: callback })
      }),
    )

    it.effect("it must not be old", () =>
      Effect.gen(function* () {
        yield* TestClock.setTime(100_000)
        const long = yield* Effect.isSuccess(resolvedWith({ ...short, nbf: 40, exp: 101 }))
        const fresh = yield* Effect.isSuccess(resolvedWith({ ...short, nbf: 60, exp: 110 }))
        const old = yield* Effect.isSuccess(resolvedWith({ ...short, nbf: 40, exp: 100 }))
        yield* TestClock.setTime(0)

        assert.deepStrictEqual([long, fresh, old], [false, true, false])
      }),
    )

    it.effect("every request must be signed, and that is announced", () =>
      Effect.gen(function* () {
        const told = yield* Installed.announced("request_object")

        assert.strictEqual(yield* refusal(clientWith(), { a: "1" }), "InvalidRequest")
        assert.deepInclude(told, {
          require_signed_request_object: true,
          request_object_signing_alg_values_supported: ["ES256"],
        })
      }),
    )
  },
)
