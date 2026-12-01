import * as AuthenticatorData from "./AuthenticatorData.ts"
import * as Cbor from "./Cbor.ts"
import { verifyAssertion, verifyRegistration, type Expected } from "./Ceremony.ts"
import * as CoseKey from "./CoseKey.ts"
import * as EcdsaSignature from "./EcdsaSignature.ts"
import { Challenge, Origin, RpId } from "./Ids.ts"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Effect, Option, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import * as SoftAuthenticator from "./testing/SoftAuthenticator.ts"

const expected: Expected = {
  challenge: Challenge.make("Y2hhbGxlbmdl"),
  origins: [Origin.make("https://id.example")],
  rpId: RpId.make("id.example"),
  userVerification: "required",
}

const situation: SoftAuthenticator.Situation = {
  challenge: expected.challenge,
  origin: "https://id.example",
  rpId: "id.example",
  flags: 0x05,
  signCount: 1,
}

const wrong = [
  ["another challenge", { challenge: "b3RoZXI" }],
  ["another origin", { origin: "https://evil.example" }],
  ["another site", { rpId: "evil.example" }],
  ["the other ceremony", { type: "webauthn.other" }],
  ["another site's frame", { crossOrigin: true }],
  ["nobody present", { flags: 0x04 }],
  ["nobody verified", { flags: 0x01 }],
  ["backed up but not eligible", { flags: 0x15 }],
] as const

const withData = (value: Cbor.Cbor): string =>
  Base64Url.encode(SoftAuthenticator.encode(new Map([["authData", value]])))

const flagged = (length: number): Uint8Array => new Uint8Array(length).with(32, 0x40)

const repeat = (count: number, value: number): ReadonlyArray<number> =>
  Array.from({ length: count }, () => value)

const enrolled = Effect.fnUntraced(function* (kind: SoftAuthenticator.Kind) {
  const authenticator = yield* SoftAuthenticator.make(kind)
  const response = yield* authenticator.register(situation)
  const credential = yield* verifyRegistration(response, expected)

  return { authenticator, credential }
})

layer(BunCrypto.layer)("passkeys", (test) => {
  test.effect.each(["ES256", "EdDSA", "RS256"] as const)(
    "register and sign in with %s",
    Effect.fn(function* (kind) {
      const { authenticator, credential } = yield* enrolled(kind)
      const response = yield* authenticator.assert({ ...situation, signCount: 2 })
      const verified = yield* verifyAssertion(response, credential, expected)

      assert.strictEqual(credential.id, authenticator.id)
      assert.strictEqual(credential.key.algorithm, kind)
      assert.deepStrictEqual(verified, { signCount: 2, backedUp: false, userVerified: true })
    }),
  )

  describe("registration", () => {
    test.effect.each(wrong)(
      "with %s is refused",
      Effect.fn(function* ([, change]) {
        const authenticator = yield* SoftAuthenticator.make("EdDSA")
        const response = yield* authenticator.register({ ...situation, ...change })
        const error = yield* Effect.flip(verifyRegistration(response, expected))

        assert.strictEqual(error._tag, "CeremonyRefused")
      }),
    )

    test.effect("that cannot be read is refused", () =>
      Effect.gen(function* () {
        const authenticator = yield* SoftAuthenticator.make("EdDSA")
        const good = yield* authenticator.register(situation)
        const { authenticatorData } = yield* authenticator.assert(situation)
        const plain = Uint8Array.fromBase64(authenticatorData, { alphabet: "base64url" })
        const attestations = [
          "!",
          "AA",
          "9g",
          "_w",
          withData("text"),
          withData(new Uint8Array(3)),
          withData(plain),
        ]
        const errors = yield* Effect.forEach(attestations, (attestationObject) =>
          Effect.flip(verifyRegistration({ ...good, attestationObject }, expected)),
        )
        const client = yield* Effect.flip(
          verifyRegistration({ ...good, clientDataJSON: "AA" }, expected),
        )

        ;[...errors, client].map((error) => assert.strictEqual(error._tag, "CeremonyRefused"))
      }),
    )

    test.effect("may skip verifying the person when that is only preferred", () =>
      Effect.gen(function* () {
        const authenticator = yield* SoftAuthenticator.make("EdDSA")
        const response = yield* authenticator.register({ ...situation, flags: 0x19 })
        const registered = yield* verifyRegistration(response, {
          ...expected,
          userVerification: "preferred",
        })

        assert.include(registered, { userVerified: false, backedUp: true })
      }),
    )
  })

  describe("sign-in", () => {
    test.effect.each(wrong)(
      "with %s is refused",
      Effect.fn(function* ([, change]) {
        const { authenticator, credential } = yield* enrolled("EdDSA")
        const response = yield* authenticator.assert({ ...situation, signCount: 2, ...change })
        const error = yield* Effect.flip(verifyAssertion(response, credential, expected))

        assert.strictEqual(error._tag, "CeremonyRefused")
      }),
    )

    test.effect("by another key, or with a changed or unreadable signature, is refused", () =>
      Effect.gen(function* () {
        const { authenticator, credential } = yield* enrolled("ES256")
        const stranger = yield* SoftAuthenticator.make("ES256")
        const own = yield* authenticator.assert({ ...situation, signCount: 2 })
        const theirs = yield* stranger.assert({ ...situation, signCount: 2 })
        const errors = yield* Effect.all([
          Effect.flip(verifyAssertion(theirs, credential, expected)),
          Effect.flip(verifyAssertion({ ...own, signature: "AA" }, credential, expected)),
          Effect.flip(
            verifyAssertion(
              { ...own, authenticatorData: theirs.authenticatorData.slice(0, 20) },
              credential,
              expected,
            ),
          ),
        ])

        assert.deepStrictEqual(
          errors.map(({ reason }) => reason),
          [
            "the signature is not valid",
            "the signature cannot be read",
            "the authenticator data cannot be read",
          ],
        )
      }),
    )

    test.effect("with a counter that did not advance is refused, unless counters are unused", () =>
      Effect.gen(function* () {
        const { authenticator, credential } = yield* enrolled("EdDSA")
        const repeated = yield* authenticator.assert(situation)
        const unused = yield* authenticator.assert({ ...situation, signCount: 0 })
        const error = yield* Effect.flip(verifyAssertion(repeated, credential, expected))
        const verified = yield* verifyAssertion(unused, { ...credential, signCount: 0 }, expected)

        assert.include(error.reason, "counter")
        assert.strictEqual(verified.signCount, 0)
      }),
    )

    test.effect("with a counter that began again at nothing is refused", () =>
      Effect.gen(function* () {
        const { authenticator, credential } = yield* enrolled("EdDSA")
        const restarted = yield* authenticator.assert({ ...situation, signCount: 0 })
        const error = yield* Effect.flip(verifyAssertion(restarted, credential, expected))

        assert.include(error.reason, "counter")
      }),
    )

    test.effect("has its whole counter read", () =>
      Effect.gen(function* () {
        const { authenticator, credential } = yield* enrolled("EdDSA")
        const response = yield* authenticator.assert({ ...situation, signCount: 70_000 })
        const verified = yield* verifyAssertion(response, credential, expected)

        assert.strictEqual(verified.signCount, 70_000)
      }),
    )

    test.effect("may come from any of the site's origins, and no other", () =>
      Effect.gen(function* () {
        const { authenticator, credential } = yield* enrolled("EdDSA")
        const origins = [...expected.origins, Origin.make("https://www.id.example")]
        const response = yield* authenticator.assert({ ...situation, signCount: 2 })
        const verified = yield* verifyAssertion(response, credential, { ...expected, origins })
        const none = yield* Effect.flip(
          verifyAssertion(response, credential, { ...expected, origins: [] }),
        )

        assert.strictEqual(verified.signCount, 2)
        assert.strictEqual(none.reason, "the origin is not ours")
      }),
    )

    test.effect("with a signature of the wrong size is refused", () =>
      Effect.gen(function* () {
        const { authenticator, credential } = yield* enrolled("EdDSA")
        const own = yield* authenticator.assert({ ...situation, signCount: 2 })
        const error = yield* Effect.flip(
          verifyAssertion({ ...own, signature: "AAAA" }, credential, expected),
        )

        assert.strictEqual(error.reason, "the signature is not valid")
      }),
    )
  })

  test.effect("authenticator data that ends inside its credential is refused", () =>
    Effect.gen(function* () {
      const long = flagged(60).with(54, 200)
      const errors = yield* Effect.all([
        Effect.flip(AuthenticatorData.parse(flagged(40))),
        Effect.flip(AuthenticatorData.parse(long)),
        Effect.flip(AuthenticatorData.parse(flagged(60))),
      ])

      errors.map((error) => assert.strictEqual(error._tag, "AuthenticatorDataInvalid"))
    }),
  )
})

const WellFormed = Schema.String.check(
  Schema.makeFilter((text) => text.isWellFormed(), { expected: "well-formed text" }),
)

describe("names of a site", () => {
  it.each([
    [RpId, "id.example", true],
    [RpId, "localhost", true],
    [RpId, "https://id.example", false],
    [RpId, "ID.example", false],
    [RpId, "", false],
    [RpId, "!id.example", false],
    [RpId, `${"a.".repeat(126)}a`, true],
    [RpId, `${"a.".repeat(126)}aa`, false],
    [Challenge, "abc", true],
    [Challenge, "!abc", false],
    [Challenge, "abc!", false],
    [Origin, "https://id.example", true],
    [Origin, "https://id.example/", false],
    [Origin, "id.example", false],
  ] as const)("%s %s is %s", (schema, value, valid) => {
    assert.strictEqual(Schema.is(schema)(value), valid)
  })
})

describe("CBOR", () => {
  const Value = Schema.Union([
    Schema.Int.check(Schema.isBetween({ minimum: -60_000, maximum: 60_000 })),
    WellFormed,
    Schema.Boolean,
    Schema.Null,
  ])

  it.effect.prop(
    "reads back what was written",
    [Schema.Array(Value)],
    Effect.fnUntraced(function* ([list]) {
      const items = list.slice(0, 20)
      const bytes = SoftAuthenticator.encode(items)

      assert.deepStrictEqual(yield* Cbor.decode(bytes), items)
    }),
  )

  it.effect.each([
    ["nothing", []],
    ["text that ends early", [0x62, 0x61]],
    ["an unsupported length", [0x1b]],
    ["a length that ends early", [0x19, 1]],
    ["text that is not UTF-8", [0x61, 0xff]],
    ["a tag", [0xc0, 0x01]],
    ["an undefined value", [0xf7]],
    ["a key that is a list", [0xa1, 0x80, 0x01]],
    ["a key that repeats", [0xa2, 0x01, 0x01, 0x01, 0x02]],
    ["a list that is too long", [0x99, 0x10, 0x00]],
    ["something after the value", [0x01, 0x01]],
    ["lists nested too deeply", [...repeat(12, 0x81), 0x01]],
    ["maps nested too deeply", [...repeat(12, 0xa1).flatMap((head) => [head, 0x01]), 0x01]],
    ["a tag of nothing", [0xc0]],
    ["a list that ends early", [0x82, 0x01]],
  ] as const)(
    "%s is refused",
    Effect.fn(function* ([, given]) {
      const error = yield* Effect.flip(Cbor.decode(Uint8Array.from(given)))

      assert.strictEqual(error._tag, "CborInvalid")
    }),
  )

  it.effect("a four byte length is read", () =>
    Effect.map(Cbor.decode(Uint8Array.from([0x1a, 1, 0, 0, 0])), (value) =>
      assert.strictEqual(value, 2 ** 24),
    ),
  )
})

describe("COSE keys", () => {
  it.effect.each([
    ["not a map", 1],
    ["an unknown kind", new Map<number, Cbor.Cbor>([[1, 9]])],
    [
      "a curve point that is missing",
      new Map<number, Cbor.Cbor>([
        [1, 2],
        [3, -7],
        [-1, 1],
      ]),
    ],
  ] as const)(
    "that are %s are refused",
    Effect.fn(function* ([, value]) {
      const error = yield* Effect.flip(CoseKey.decode(value))

      assert.strictEqual(error._tag, "CoseKeyInvalid")
    }),
  )
})

describe("ECDSA signatures", () => {
  const zeros = repeat(31, 0)

  it("are padded to fixed halves", () => {
    const raw = EcdsaSignature.fromDer(Uint8Array.from([0x30, 6, 2, 1, 5, 2, 1, 0]))

    assert.deepStrictEqual(
      Option.map(raw, (bytes) => [...bytes]),
      Option.some([...zeros, 5, ...zeros, 0]),
    )
  })

  it.each([
    ["another type", [0x31, 6, 2, 1, 5, 2, 1, 7]],
    ["another length", [0x30, 7, 2, 1, 5, 2, 1, 7]],
    ["no integer", [0x30, 6, 3, 1, 5, 2, 1, 7]],
    ["only one integer", [0x30, 3, 2, 1, 5]],
    ["an empty integer", [0x30, 5, 2, 0, 2, 1, 7]],
    ["an integer that ends early", [0x30, 6, 2, 1, 5, 2, 9, 7]],
    ["something at the end", [0x30, 7, 2, 1, 5, 2, 1, 7, 0]],
    ["an integer too large", [0x30, 38, 2, 33, ...repeat(33, 1), 2, 1, 7]],
  ])("with %s are refused", (_, given) => {
    assert.isTrue(Option.isNone(EcdsaSignature.fromDer(Uint8Array.from(given))))
  })
})
