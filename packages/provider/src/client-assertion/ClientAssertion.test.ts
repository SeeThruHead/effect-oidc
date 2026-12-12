import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option, type Schema } from "effect"
import { TestClock } from "effect/testing"
import { Authentication, type Client } from "../client/Client.ts"
import { AuthenticationMethods } from "../client/ClientAuthentication.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import { ClientKeys } from "../client-documents/ClientKeys.ts"
import { Reply, answer, features } from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { ClientId } from "../identifier/Ids.ts"
import { Records } from "../storage/Records.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { asserted, keyPair, signed } from "../testing/Keys.ts"
import * as Receiver from "../testing/Receiver.ts"
import { clientWith, issuer, presentedWith } from "../testing/Samples.ts"
import { ClientAssertion, type Options } from "./ClientAssertion.ts"

const Token = Layer.effectDiscard(
  Features.add(
    features({
      name: "token",
      path: "/token",
      methods: ["POST"],
      handle: () => Effect.succeed(answer(Reply.cases.Empty.make({}))),
    }),
  ),
)

const live = (options?: Options) =>
  ClientAssertion.layer(options).pipe(
    Layer.provideMerge(Token),
    Layer.provide(ClientKeys.layer),
    Layer.provide(ClientDocuments.layer),
    Layer.provideMerge(Receiver.layer),
    Layer.provideMerge(Foundation.layer()),
    Layer.provideMerge(BunCrypto.layer),
  )

const withKeys = (jwks: Schema.JsonObject, metadata: Schema.JsonObject): Schema.JsonObject =>
  Object.fromEntries([["jwks", jwks], ...Object.entries(metadata)])

const holder = Effect.fnUntraced(function* (metadata: Schema.JsonObject = {}) {
  const { jwks, signing } = yield* keyPair("k")
  const client = clientWith({
    id: ClientId.make("holder"),
    authentication: Authentication.cases.Confidential.make({
      method: "private_key_jwt",
      secrets: [],
    }),
    metadata: withKeys(jwks, metadata),
  })

  return { client, signing }
})

const fine = { iss: "holder", sub: "holder", aud: issuer, exp: 60, jti: "one" }

const proves = Effect.fnUntraced(function* (client: Client, token: string) {
  const { claim } = yield* Installed.entry(AuthenticationMethods, "private_key_jwt")
  const found = claim(presentedWith(asserted(token)))

  return yield* Option.match(found, {
    onNone: () => Effect.succeed(false),
    onSome: ({ verify }) => verify(client),
  })
})

const tried = Effect.fnUntraced(function* (
  changes: Readonly<Record<string, Schema.Json>>,
  metadata: Schema.JsonObject = {},
) {
  const { client, signing } = yield* holder(metadata)
  const token = yield* signed(signing, { ...fine, jti: JSON.stringify(changes), ...changes })

  return yield* proves(client, token)
})

layer(live())("an app that signs an assertion", (it) => {
  it.effect("is the one it names, once it is checked", () =>
    Effect.gen(function* () {
      const { claim } = yield* Installed.entry(AuthenticationMethods, "private_key_jwt")
      const { signing } = yield* holder()
      const own = yield* signed(signing, fine)
      const others = yield* signed(signing, { ...fine, iss: "platform" })
      const found = claim(presentedWith(asserted(own)))

      assert.strictEqual(Option.map(found, ({ client }) => client).pipe(Option.getOrNull), "holder")
      assert.deepStrictEqual(claim(presentedWith(asserted(others))), Option.none())
      assert.deepStrictEqual(claim(presentedWith()), Option.none())
    }),
  )

  it.effect.each([
    ["to the issuer", {}],
    ["to an endpoint", { aud: `${issuer}/token` }],
    ["to several", { aud: ["https://other.example", `${issuer}/token`] }],
    ["that starts in half a minute", { nbf: 30 }],
    ["that ran out just now", { exp: -29 }],
    ["that lasts an hour", { exp: 3600 }],
  ] as const)(
    "proves itself by one %s",
    Effect.fn(function* ([, changes]) {
      assert.isTrue(yield* tried({ ...changes }))
    }),
  )

  it.effect.each([
    ["by another", { iss: "another" }],
    ["about another", { sub: "another" }],
    ["to another", { aud: "https://elsewhere.example" }],
    ["to no endpoint of ours", { aud: `${issuer}/elsewhere` }],
    ["without an id", { jti: "" }],
    ["that has run out", { exp: -30 }],
    ["that lasts too long", { exp: 3601 }],
    ["that starts later", { nbf: 31 }],
  ] as const)(
    "does not prove itself by one %s",
    Effect.fn(function* ([, changes]) {
      assert.isFalse(yield* tried({ ...changes }))
    }),
  )

  it.effect("does not prove itself by one that is another's, though the key is its own", () =>
    Effect.gen(function* () {
      const { client, signing } = yield* holder()
      const named = { ...fine, iss: "another", sub: "another", jti: "named" }
      const token = yield* signed(signing, named)
      const another = clientWith({ ...client, id: ClientId.make("another") })

      assert.isFalse(yield* proves(client, token))
      assert.isTrue(yield* proves(another, token))
    }),
  )

  it.effect("is remembered until a little after it has run out", () =>
    Effect.gen(function* () {
      const records = yield* Records
      yield* records.purge(DateTime.makeUnsafe(100_000_000))
      yield* tried({ exp: 100 })
      const early = yield* records.purge(DateTime.makeUnsafe(100_000))
      const late = yield* records.purge(DateTime.makeUnsafe(10_000_000))

      assert.strictEqual(early, 0)
      assert.isAtLeast(late, 1)
    }),
  )

  it.effect("is judged by the time it is now", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(1_000_000)
      const answers = yield* Effect.all([
        tried({ exp: 1060, nbf: 1030 }),
        tried({ exp: 970 }),
        tried({ exp: 4601 }),
      ])
      yield* TestClock.setTime(0)

      assert.deepStrictEqual(answers, [true, false, false])
    }),
  )

  it.effect("may use each once, until it has run out", () =>
    Effect.gen(function* () {
      const { client, signing } = yield* holder()
      const token = yield* signed(signing, { ...fine, jti: "twice" })
      const other = clientWith({ ...client, id: ClientId.make("other") })
      const others = yield* signed(signing, { ...fine, iss: "other", sub: "other", jti: "twice" })

      assert.deepStrictEqual(
        [yield* proves(client, token), yield* proves(client, token), yield* proves(other, others)],
        [true, false, true],
      )
    }),
  )

  it.effect("must use its own key, in the algorithm it registered", () =>
    Effect.gen(function* () {
      const { client } = yield* holder()
      const stranger = yield* keyPair("k")
      const forged = yield* signed(stranger.signing, { ...fine, jti: "forged" })
      const otherAlgorithm = yield* tried({ a: 1 }, { token_endpoint_auth_signing_alg: "RS256" })
      const same = yield* tried({ a: 2 }, { token_endpoint_auth_signing_alg: "ES256" })

      assert.isFalse(yield* proves(client, forged))
      assert.deepStrictEqual([otherAlgorithm, same], [false, true])
    }),
  )

  it.effect("must be one that does", () =>
    Effect.gen(function* () {
      const { client, signing } = yield* holder()
      const token = yield* signed(signing, { ...fine, jti: "kind" })
      const authentication = Authentication.cases.Confidential.make({
        method: "client_secret_basic",
        secrets: [],
      })

      assert.isFalse(yield* proves(clientWith({ ...client, authentication }), token))
      assert.isFalse(
        yield* proves(
          clientWith({
            ...client,
            authentication: Authentication.cases.Public.make({}),
            pkce: "Required",
          }),
          token,
        ),
      )
    }),
  )

  it.effect("is an outage, not a refusal, while it cannot be remembered", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(Failing.during("insert client-assertions", tried({ b: 1 })))

      assert.strictEqual(error._tag, "ServerError")
    }),
  )

  it.effect("is told which algorithms it may use", () =>
    Effect.gen(function* () {
      const told = yield* Installed.announced("client_assertion")
      const algorithms = told["token_endpoint_auth_signing_alg_values_supported"]

      assert.include(algorithms, "ES256")
    }),
  )
})

const strict: Options = { audience: "IssuerOnly", algorithms: ["EdDSA"] }

layer(live({ audience: "IssuerOnly" }))("where only the issuer may be named", (it) => {
  it.effect("an endpoint, or a list, is no audience", () =>
    Effect.gen(function* () {
      const answers = yield* Effect.all([
        tried({ aud: issuer }),
        tried({ aud: `${issuer}/token` }),
        tried({ aud: [issuer] }),
      ])

      assert.deepStrictEqual(answers, [true, false, false])
    }),
  )
})

layer(live(strict))("where the algorithms are said", (it) => {
  it.effect("no other is taken", () =>
    Effect.gen(function* () {
      assert.isFalse(yield* tried({}))
      assert.deepStrictEqual(yield* Installed.announced("client_assertion"), {
        token_endpoint_auth_signing_alg_values_supported: ["EdDSA"],
      })
    }),
  )
})
