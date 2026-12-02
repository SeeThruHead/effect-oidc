import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { DateTime, Effect, Exit, Layer, Option, Schema } from "effect"
import { TestClock } from "effect/testing"
import { UnlistedMethods } from "../client/ClientAuthentication.ts"
import type { Client } from "../client/Client.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import { ClientKeys } from "../client-documents/ClientKeys.ts"
import { ClientId } from "../identifier/Ids.ts"
import { Records } from "../storage/Records.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { asserted, keyPair, signed } from "../testing/Keys.ts"
import * as Receiver from "../testing/Receiver.ts"
import { clientWith, issuer, presentedWith, publicClient } from "../testing/Samples.ts"
import { FederatedCredentials, FederatedIdentity } from "./FederatedCredentials.ts"

const Live = FederatedCredentials.layer.pipe(
  Layer.provide(ClientKeys.layer),
  Layer.provide(ClientDocuments.layer),
  Layer.provideMerge(Receiver.layer),
  Layer.provideMerge(Foundation.layer()),
  Layer.provideMerge(BunCrypto.layer),
)

const PLATFORM = "https://platform.example"

const fine = { iss: PLATFORM, sub: "job", aud: issuer, exp: 60 }

const trusting = Effect.fnUntraced(function* (changes: Schema.JsonObject = {}) {
  const { jwks, signing } = yield* keyPair("k")
  const identity = { issuer: PLATFORM, subject: "job", jwks }
  const metadata = {
    federated_identities: [
      { issuer: PLATFORM, subject: "another", jwks },
      Object.fromEntries([...Object.entries(identity), ...Object.entries(changes)]),
    ],
  }

  return { client: clientWith({ id: ClientId.make("app"), metadata }), signing, metadata }
})

const claimOf = Effect.fnUntraced(function* (
  token: string,
  parameters: Readonly<Record<string, string>> = {},
) {
  const { claim } = yield* Installed.entry(UnlistedMethods, "federated")

  return claim(presentedWith({ ...asserted(token), ...parameters }))
})

const proves = Effect.fnUntraced(function* (client: Client, token: string) {
  const { verify } = Option.getOrThrow(yield* claimOf(token))

  return yield* verify(client)
})

const tried = Effect.fnUntraced(function* (
  claims: Readonly<Record<string, Schema.Json>>,
  identity: Schema.JsonObject = {},
) {
  const { client, signing } = yield* trusting(identity)
  const token = yield* signed(signing, { ...fine, ...claims })

  return yield* proves(client, token)
})

layer(Live)("a token of an app's own platform", (test) => {
  test.effect("is for the app that is named beside it, or else the one it is about", () =>
    Effect.gen(function* () {
      const { signing } = yield* trusting()
      const token = yield* signed(signing, fine)
      const named = yield* claimOf(token, { client_id: "app" })
      const unnamed = yield* claimOf(token)
      const own = yield* claimOf(yield* signed(signing, { ...fine, iss: "job" }))
      const names = [named, unnamed, own].map((found) =>
        Option.getOrNull(Option.map(found, ({ client }) => client)),
      )

      assert.deepStrictEqual(names, ["app", "job", null])
    }),
  )

  test.effect("proves an app that trusts the platform for that subject", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(
        yield* Effect.all([
          tried({}),
          tried({ aud: [issuer, "other"] }),
          tried({ nbf: 30 }),
          tried({ aud: "mine" }, { audience: "mine" }),
        ]),
        [true, true, true, true],
      )
    }),
  )

  test.effect.each([
    ["about another", { sub: "stranger" }, {}],
    ["by another platform", { iss: "https://other.example" }, {}],
    ["to another", { aud: "https://other.example" }, {}],
    ["to us, where the app says otherwise", {}, { audience: "mine" }],
    ["that has run out", { exp: -30 }, {}],
    ["that starts later", { nbf: 31 }, {}],
  ] as const)(
    "proves nothing when it is %s",
    Effect.fn(function* ([, claims, identity]) {
      assert.isFalse(yield* tried({ ...claims }, { ...identity }))
    }),
  )

  test.effect("proves nothing for an app that trusts nobody, or has no secret to replace", () =>
    Effect.gen(function* () {
      const { metadata, signing } = yield* trusting()
      const token = yield* signed(signing, fine)
      const answers = yield* Effect.all([
        proves(clientWith(), token),
        proves(clientWith({ metadata: { federated_identities: 1 } }), token),
        proves(publicClient({ metadata }), token),
      ])

      assert.deepStrictEqual(answers, [false, false, false])
    }),
  )

  test.effect("is judged by the time it is now", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(1_000_000)
      const answers = yield* Effect.all([
        tried({ exp: 1060, nbf: 1030 }),
        tried({ exp: 970 }),
        tried({ exp: 1060, nbf: 1031 }),
      ])
      yield* TestClock.setTime(0)

      assert.deepStrictEqual(answers, [true, false, false])
    }),
  )

  test.effect("that may be used once is remembered until it has run out, and no longer", () =>
    Effect.gen(function* () {
      const records = yield* Records
      yield* records.purge(DateTime.makeUnsafe(1_000_000))
      yield* tried({ jti: "kept" }, { single_use: true })
      const early = yield* records.purge(DateTime.makeUnsafe(60_000))
      const late = yield* records.purge(DateTime.makeUnsafe(1_000_000))

      assert.deepStrictEqual([early, late], [0, 1])
    }),
  )

  test.effect("must be signed by a key of the platform", () =>
    Effect.gen(function* () {
      const { client } = yield* trusting()
      const stranger = yield* keyPair("k")

      assert.isFalse(yield* proves(client, yield* signed(stranger.signing, fine)))
    }),
  )

  test.effect("may be used once, where the app says so, and then must have an id", () =>
    Effect.gen(function* () {
      const { client, signing } = yield* trusting({ single_use: true })
      const named = yield* signed(signing, { ...fine, jti: "one" })
      const nameless = yield* signed(signing, fine)
      const { client: open, signing: key } = yield* trusting()
      const often = yield* signed(key, { ...fine, jti: "one" })
      const answers = yield* Effect.all([
        proves(client, named),
        proves(client, named),
        proves(client, nameless),
        proves(open, often),
        proves(open, often),
      ])

      assert.deepStrictEqual(answers, [true, false, false, true, true])
    }),
  )

  test.effect(
    "that may be used once is an outage, not a refusal, while that cannot be remembered",
    () =>
      Effect.gen(function* () {
        const error = yield* Effect.flip(
          Failing.during("insert federated-tokens", tried({ jti: "two" }, { single_use: true })),
        )

        assert.strictEqual(error._tag, "ServerError")
      }),
  )
})

const isOne = (value: unknown) => Exit.isSuccess(Schema.decodeUnknownExit(FederatedIdentity)(value))

describe("an identity an app trusts", () => {
  it("has keys, or the address of them", () => {
    const identity = { issuer: PLATFORM, subject: "job" }

    assert.isTrue(isOne({ ...identity, jwks: { keys: [] } }))
    assert.isTrue(isOne({ ...identity, jwks_uri: `${PLATFORM}/keys` }))
    assert.isFalse(isOne(identity))
    assert.isFalse(isOne({ ...identity, subject: "", jwks: { keys: [] } }))
  })
})
