import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { Scopes } from "../account/Scopes.ts"
import { StandardModes } from "../authorization/ResponseMode.ts"
import { Endpoints, Metadata, Reply, features } from "../endpoint/Endpoint.ts"
import { answer } from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { callWith, issuer } from "../testing/Samples.ts"
import { Discovery } from "./Discovery.ts"

const Extra = Layer.effectDiscard(
  Features.add([
    ...features(
      {
        name: "ping",
        path: "/ping",
        methods: ["GET"],
        handle: () => Effect.succeed(answer(Reply.cases.Empty.make({}))),
      },
      Effect.succeed({ ping_endpoint: `${issuer}/ping` }),
    ),
    Metadata.entry("a", Effect.succeed({ request_parameter_supported: true, both: "a" })),
    Metadata.entry("b", Effect.succeed({ both: "b" })),
  ]),
)

const discovering = (options: Foundation.Options = {}) =>
  Discovery.layer.pipe(
    Layer.provideMerge(Layer.mergeAll(Scopes.layer, StandardModes.layer, Extra)),
    Layer.provideMerge(
      Foundation.layer({
        algorithms: ["ES256", "EdDSA"],
        scopes: { openid: ["sub"], email: ["email", "sub"] },
        ...options,
      }),
    ),
    Layer.provide(BunCrypto.layer),
  )

layer(discovering({ acrValues: ["1", "2"] }))("the discovery document", (it) => {
  it.effect("says what there is, and features have the last word", () =>
    Effect.gen(function* () {
      const discovery = yield* Discovery
      const document = yield* discovery.document

      assert.deepStrictEqual(document, {
        issuer,
        jwks_uri: `${issuer}/jwks`,
        scopes_supported: ["openid", "email"],
        response_modes_supported: ["query", "fragment", "form_post"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["ES256", "EdDSA"],
        claims_supported: ["sub", "email"],
        claims_parameter_supported: true,
        request_parameter_supported: true,
        request_uri_parameter_supported: false,
        authorization_response_iss_parameter_supported: true,
        acr_values_supported: ["1", "2"],
        ping_endpoint: `${issuer}/ping`,
        both: "b",
      })
    }),
  )

  it.effect("is published to anybody, with the keys", () =>
    Effect.gen(function* () {
      const discovery = yield* Discovery
      const call = callWith({}, { method: "GET" })
      const document = yield* Installed.replyOf("discovery", call)
      const keys = yield* Installed.replyOf("jwks", call)

      assert.deepStrictEqual(
        document,
        Reply.cases.Document.make({
          caching: "Public",
          body: yield* discovery.document,
        }),
      )
      assert.deepStrictEqual(
        keys,
        Reply.cases.Document.make({
          caching: "Public",
          body: yield* discovery.keySet,
        }),
      )
    }),
  )

  it.effect("has its addresses, and those of the keys, open to scripts of any site", () =>
    Effect.gen(function* () {
      const document = yield* Installed.entry(Endpoints, "discovery")
      const keys = yield* Installed.entry(Endpoints, "jwks")

      assert.deepInclude(document, {
        path: "/.well-known/openid-configuration",
        methods: ["GET"],
        crossOrigin: true,
      })
      assert.deepInclude(keys, { path: "/jwks", methods: ["GET"], crossOrigin: true })
    }),
  )

  it.effect("is of the keys that are published, and nothing private", () =>
    Effect.gen(function* () {
      const discovery = yield* Discovery
      const store = yield* KeyStore
      const published = yield* store.published
      const { keys } = yield* discovery.keySet

      assert.deepStrictEqual(
        keys,
        published.map((key) => ({ ...key })),
      )
      assert.notInclude(JSON.stringify(keys), '"d"')
    }),
  )
})

const Bare = Discovery.layer.pipe(
  Layer.provideMerge(Layer.mergeAll(Scopes.layer, StandardModes.layer)),
  Layer.provideMerge(Foundation.layer()),
  Layer.provide(BunCrypto.layer),
)

layer(Bare)("a provider without features", (it) => {
  it.effect("does not claim to take signed requests", () =>
    Effect.gen(function* () {
      const discovery = yield* Discovery

      assert.deepInclude(yield* discovery.document, {
        request_parameter_supported: false,
        request_uri_parameter_supported: false,
      })
    }),
  )
})

layer(discovering())("a provider without levels of assurance", (it) => {
  it.effect("says nothing of them", () =>
    Effect.gen(function* () {
      const discovery = yield* Discovery
      const document = yield* discovery.document

      assert.notProperty(document, "acr_values_supported")
    }),
  )
})
