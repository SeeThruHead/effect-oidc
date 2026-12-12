import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Effect, Fiber, Layer, Option, Ref } from "effect"
import { HttpClient } from "effect/http"
import { TestClock } from "effect/testing"
import { Parameters } from "../endpoint/Parameters.ts"
import { ClientId } from "../identifier/Ids.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { Outgoing } from "../outgoing/Outgoing.ts"
import { ASSERTION, asserted, keyPair, signed } from "../testing/Keys.ts"
import * as Receiver from "../testing/Receiver.ts"
import { clientWith } from "../testing/Samples.ts"
import * as Assertions from "./Assertions.ts"
import { ClientDocuments } from "./ClientDocuments.ts"
import * as ClientJwt from "./ClientJwt.ts"
import { ClientKeys, sourceOf } from "./ClientKeys.ts"

const Live = ClientKeys.layer.pipe(
  Layer.provideMerge(ClientDocuments.layer),
  Layer.provideMerge(Receiver.layer),
  Layer.provideMerge(BunCrypto.layer),
)

const at = (path: string): WebUrl => WebUrl.make(`https://app.example/${path}`)

layer(Live)("a document of an app", (test) => {
  test.effect("is read from where it is", () =>
    Effect.gen(function* () {
      const documents = yield* ClientDocuments
      yield* Receiver.publish(at("page"), "hé")

      assert.strictEqual(yield* documents.text(at("page")), "hé")
    }),
  )

  test.effect("may be 128 KiB and no more", () =>
    Effect.gen(function* () {
      const documents = yield* ClientDocuments
      const most = "x".repeat(128 * 1024)
      yield* Receiver.publish(at("most"), most)
      yield* Receiver.publish(at("more"), `${most}x`)
      const read = yield* documents.text(at("most"))
      const error = yield* Effect.flip(documents.text(at("more")))

      assert.strictEqual(read.length, most.length)
      assert.strictEqual(error._tag, "DocumentUnavailable")
      assert.deepInclude(error, { url: at("more") })
    }),
  )

  test.effect("is not there when the app says no, or its address leads inside", () =>
    Effect.gen(function* () {
      const documents = yield* ClientDocuments
      const { statuses } = yield* Receiver.Receiver
      yield* Ref.set(statuses, 404)
      const missing = yield* Effect.flip(documents.text(at("missing")))
      yield* Ref.set(statuses, 200)
      const inside = yield* Effect.flip(documents.text(WebUrl.make("https://192.168.0.1/x")))

      assert.strictEqual(missing._tag, "DocumentUnavailable")
      assert.strictEqual(inside._tag, "DocumentUnavailable")
      assert.isTrue(documents.mayFetch(new URL("https://app.example/x")))
      assert.isFalse(documents.mayFetch(new URL("https://192.168.0.1/x")))
    }),
  )
})

const Never = Layer.succeed(Outgoing, {
  client: HttpClient.make(() => Effect.never),
  mayName: () => true,
})

layer(ClientDocuments.layer.pipe(Layer.provide(Never)))("a document that never comes", (test) => {
  test.effect("is given up after five seconds", () =>
    Effect.gen(function* () {
      const documents = yield* ClientDocuments
      const reading = yield* Effect.forkChild(Effect.flip(documents.text(at("slow"))))
      yield* TestClock.adjust("5 seconds")
      const error = yield* Fiber.join(reading)

      assert.strictEqual(error._tag, "DocumentUnavailable")
    }),
  )
})

layer(Live)("the keys of an app", (test) => {
  test.effect("are those it registered, or those at its address", () =>
    Effect.gen(function* () {
      const keys = yield* ClientKeys
      const verify = yield* ClientJwt.makeVerifier
      const { jwks, signing } = yield* keyPair("own")
      const remote = yield* keyPair("remote")
      yield* Receiver.publish(at("keys"), JSON.stringify(remote.jwks))
      const here = clientWith({ metadata: { jwks, jwks_uri: at("keys") } })
      const there = clientWith({ metadata: { jwks_uri: at("keys") } })
      const own = yield* signed(signing, { a: 1 })
      const far = yield* signed(remote.signing, { b: 2 })

      assert.deepStrictEqual(yield* verify(here, own, ["ES256"]), { a: 1 })
      assert.deepStrictEqual(yield* verify(there, far, ["ES256"]), { b: 2 })
      assert.isTrue(yield* Effect.isFailure(verify(here, far, ["ES256"])))
      assert.isTrue(yield* Effect.isFailure(verify(there, own, ["ES256"])))
      assert.isTrue(yield* Effect.isFailure(keys.from({}, undefined)))
    }),
  )

  test.effect("are read once in five minutes, and again for one that is new", () =>
    Effect.gen(function* () {
      const keys = yield* ClientKeys
      const url = at("rotating")
      const one = yield* keyPair("one")
      const two = yield* keyPair("two")
      const ask = (kid: string | undefined) => Effect.exit(keys.from({ jwks_uri: url }, kid))
      const fetches = Receiver.fetches(url)
      yield* Receiver.publish(url, JSON.stringify(one.jwks))
      yield* Effect.all([ask("one"), ask("one"), ask(undefined)])
      const atFirst = yield* fetches
      yield* Receiver.publish(url, JSON.stringify(two.jwks))
      yield* ask("one")
      const still = yield* fetches
      yield* ask("two")
      const forNew = yield* fetches
      yield* TestClock.adjust("5 minutes")
      yield* ask("two")
      const later = yield* fetches

      assert.deepStrictEqual([atFirst, still, forNew, later], [1, 1, 2, 3])
    }),
  )

  test.effect("are read once though there are several", () =>
    Effect.gen(function* () {
      const keys = yield* ClientKeys
      const url = at("several")
      const one = yield* keyPair("one")
      const two = yield* keyPair("two")
      yield* Receiver.publish(url, JSON.stringify({ keys: [...one.jwks.keys, ...two.jwks.keys] }))
      yield* Effect.forEach(["one", "two"], (kid) => keys.from({ jwks_uri: url }, kid))

      assert.strictEqual(yield* Receiver.fetches(url), 1)
    }),
  )

  test.effect("are none when what is at the address is not a key set", () =>
    Effect.gen(function* () {
      const keys = yield* ClientKeys
      yield* Receiver.publish(at("nonsense"), "{}")
      const error = yield* Effect.flip(keys.from({ jwks_uri: at("nonsense") }, undefined))

      assert.strictEqual(error._tag, "NoClientKeys")
    }),
  )

  test.effect("are none while the address does not answer", () =>
    Effect.gen(function* () {
      const keys = yield* ClientKeys
      const inside = WebUrl.make("https://192.168.0.1/keys")
      const error = yield* Effect.flip(keys.from({ jwks_uri: inside }, undefined))

      assert.strictEqual(error._tag, "DocumentUnavailable")
    }),
  )
})

describe("the keys an app registered", () => {
  it("are none where they cannot be read", () => {
    assert.deepStrictEqual(sourceOf(clientWith({ metadata: { jwks: 1 } })), {})
    assert.deepStrictEqual(sourceOf(clientWith()), {})
  })
})

layer(Live)("a token an app signed", (test) => {
  test.effect("is taken in the algorithms that are allowed, unchanged", () =>
    Effect.gen(function* () {
      const verify = yield* ClientJwt.makeVerifier
      const { jwks, signing } = yield* keyPair("k")
      const client = clientWith({ id: ClientId.make("k"), metadata: { jwks } })
      const token = yield* signed(signing, { a: 1 })
      const [header = "", payload = "", signature = ""] = token.split(".")
      const tampered = [header, `${payload.slice(0, -1)}A`, signature].join(".")
      const errors = yield* Effect.all([
        Effect.flip(verify(client, token, ["RS256"])),
        Effect.flip(verify(client, tampered, ["ES256"])),
        Effect.flip(verify(client, "x", ["ES256"])),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "ClientJwtInvalid"))
      assert.include(ClientJwt.algorithms, "ES256")
      assert.notInclude(ClientJwt.algorithms, "none")
    }),
  )
})

const body = btoa(JSON.stringify({ iss: "a", sub: "b" })).replaceAll("=", "")

const assertion = `x.${body}.x`

const presented = (parameters: Readonly<Record<string, string>>) =>
  Assertions.presentedIn(Parameters.make({ ...parameters }))

const current = (now: number) => Assertions.isCurrent(now, { exp: 100, nbf: 50 })

describe("an assertion", () => {
  it("says who it is from and about, before anybody checked", () => {
    const found = presented(asserted(assertion))

    assert.deepStrictEqual(found, Option.some({ token: assertion, issuer: "a", subject: "b" }))
    assert.isFalse(Option.exists(found, Assertions.isFromClient))
    assert.isTrue(Assertions.isFromClient({ token: assertion, issuer: "a", subject: "a" }))
  })

  it.each([
    {},
    { client_assertion: assertion },
    { client_assertion: assertion, client_assertion_type: "other" },
    { client_assertion_type: ASSERTION },
    asserted("flat"),
    asserted("a.!.c"),
    asserted(`a.${btoa("{}")}.c`),
  ])("is not %o", (parameters) => {
    assert.deepStrictEqual(presented({ ...parameters }), Option.none())
  })

  it("is current from its start to its end, give or take half a minute", () => {
    assert.deepStrictEqual([19, 20, 100, 129, 130].map(current), [false, true, true, true, false])
    assert.isTrue(Assertions.isCurrent(-1000, { exp: 100 }))
    assert.strictEqual(Assertions.forgetAfter({ exp: 100 }), 130)
  })
})
