import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option, Redacted, Schema } from "effect"
import { Jwk, Jws } from "effect/jose"
import { TestClock } from "effect/testing"
import { ExtensionKinds } from "../authorization/RequestExtensions.ts"
import { RequestProofs } from "../authorization/RequestProofs.ts"
import { DpopNonceRequired } from "../endpoint/OAuthError.ts"
import { Parameters as Given } from "../endpoint/Parameters.ts"
import { AccessToken } from "../identifier/Ids.ts"
import { Records } from "../storage/Records.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { callWith, clientWith, grantWith, issuer, presentedWith } from "../testing/Samples.ts"
import { ConfirmationKinds } from "../token/Confirmations.ts"
import { TokenChecks } from "../token/TokenEndpoint.ts"
import { TokenRules, type TokenChange } from "../token/TokenRules.ts"
import { KeyBoundTokens, type Options } from "./KeyBoundTokens.ts"

const live = (options?: Options) =>
  KeyBoundTokens.layer(options).pipe(
    Layer.provideMerge(Foundation.layer()),
    Layer.provideMerge(BunCrypto.layer),
  )

const encodeJson = Schema.encodeEffect(Schema.fromJsonString(Schema.Json))

const encodeKey = Schema.encodeEffect(Schema.toCodecJson(Jwk.PublicJwk))

const holder = Effect.fnUntraced(function* (algorithm: Jwk.AsymmetricAlgorithm = "ES256") {
  const pair = yield* Jwk.generateKeyPair({ algorithm })
  const signing = yield* Jwk.importPrivate(pair.privateKey, algorithm)
  const { kid: _, ...jwk } = pair.publicKey
  const published = yield* encodeKey(pair.publicKey)

  return { signing, jwk, published, thumbprint: yield* Jwk.thumbprint(pair.publicKey) }
})

type Holder = Effect.Success<ReturnType<typeof holder>>

type Changes = {
  readonly claims?: Readonly<Record<string, Schema.Json>>
  readonly header?: Readonly<Record<string, Schema.Json>>
}

const TOKEN_URL = `${issuer}/token`

const proofOf = Effect.fnUntraced(function* (
  { published, signing }: Holder,
  { claims = {}, header = {} }: Changes = {},
) {
  const secrets = yield* Secrets
  const jti = yield* secrets.mint((text) => text)
  const payload = yield* encodeJson({ jti, htm: "POST", htu: TOKEN_URL, iat: 0, ...claims })
  const jws = yield* Jws.sign(new TextEncoder().encode(payload), signing, {
    typ: "dpop+jwt",
    jwk: published,
    ...header,
  })

  return Redacted.value(jws)
})

const demanding = clientWith({ metadata: { dpop_bound_access_tokens: true } })

const ruled = Effect.fnUntraced(function* (
  proof: string | undefined,
  options: {
    readonly client?: ReturnType<typeof clientWith>
    readonly promised?: string
    readonly grantType?: string
  } = {},
) {
  const rule = yield* Installed.entry(TokenRules, "dpop")
  const { client = clientWith(), grantType = "authorization_code", promised } = options

  return yield* rule({
    client,
    grant: grantWith(promised === undefined ? {} : { extensions: { dpop_jkt: promised } }),
    scopes: [],
    presented: presentedWith(
      { grant_type: grantType },
      { proofs: proof === undefined ? {} : { dpop: proof } },
    ),
  })
})

const refusal = (...asked: Parameters<typeof ruled>) =>
  Effect.map(Effect.flip(ruled(...asked)), ({ _tag }) => _tag)

const boundTo = (jkt: string): TokenChange => ({ bound: { jkt } })

layer(live())("a proof of a key", (it) => {
  it.effect.each(["ES256", "EdDSA", "PS256"] as const)(
    "of %s binds the token to it",
    Effect.fn(function* (algorithm) {
      const key = yield* holder(algorithm)
      const proof = yield* proofOf(key)

      assert.deepStrictEqual(yield* ruled(proof), boundTo(key.thumbprint))
    }),
  )

  it.effect.each([
    ["for another method", { claims: { htm: "GET" } }],
    ["for another address", { claims: { htu: `${issuer}/other` } }],
    ["for no address", { claims: { htu: "nowhere" } }],
    ["that is old", { claims: { iat: -61 } }],
    ["that is ahead", { claims: { iat: 11 } }],
    ["without an id", { claims: { jti: "" } }],
    ["with an id that is too long", { claims: { jti: "x".repeat(513) } }],
    ["of another type", { header: { typ: "jwt" } }],
    ["without its key", { header: { jwk: "none" } }],
  ] as const)(
    "%s is none",
    Effect.fn(function* ([, changes]) {
      const proof = yield* proofOf(yield* holder(), changes)

      assert.strictEqual(yield* refusal(proof), "InvalidDpopProof")
    }),
  )

  it.effect.each([
    ["with a query on its address", { claims: { htu: `${TOKEN_URL}?a=1#b` } }],
    ["a minute old", { claims: { iat: -60 } }],
    ["ten seconds ahead", { claims: { iat: 10 } }],
    ["of the long name of its type", { header: { typ: "application/dpop+jwt" } }],
  ] as const)(
    "%s is one",
    Effect.fn(function* ([, changes]) {
      const proof = yield* proofOf(yield* holder(), changes)

      assert.isTrue(yield* Effect.isSuccess(ruled(proof)))
    }),
  )

  it.effect("must be signed by the key in it, and not changed", () =>
    Effect.gen(function* () {
      const key = yield* holder()
      const other = yield* holder()
      const forged = yield* proofOf({ ...key, published: other.published })
      const proof = yield* proofOf(key)
      const [header = "", payload = "", signature = ""] = proof.split(".")
      const changed = [header, `${payload.slice(0, -2)}AA`, signature].join(".")

      assert.strictEqual(yield* refusal(forged), "InvalidDpopProof")
      assert.strictEqual(yield* refusal(changed), "InvalidDpopProof")
      assert.strictEqual(yield* refusal("x"), "InvalidDpopProof")
    }),
  )

  it.effect("is remembered as long as it would be taken, and no longer", () =>
    Effect.gen(function* () {
      const records = yield* Records
      yield* records.purge(DateTime.makeUnsafe(1_000_000))
      yield* ruled(yield* proofOf(yield* holder()))
      const early = yield* records.purge(DateTime.makeUnsafe(60_000))
      const late = yield* records.purge(DateTime.makeUnsafe(1_000_000))

      assert.deepStrictEqual([early, late], [0, 1])
    }),
  )

  it.effect("is good once, for each key", () =>
    Effect.gen(function* () {
      const key = yield* holder()
      const other = yield* holder()
      const claims = { jti: "same" }
      const proof = yield* proofOf(key, { claims })
      yield* ruled(proof)
      const again = yield* refusal(proof)
      const others = yield* Effect.isSuccess(ruled(yield* proofOf(other, { claims })))
      const down = yield* Failing.during("insert dpop-proofs", refusal(yield* proofOf(key)))

      assert.strictEqual(again, "InvalidDpopProof")
      assert.isTrue(others)
      assert.strictEqual(down, "ServerError")
    }),
  )
})

layer(live())("a token", (it) => {
  it.effect("is bound only when a proof comes, or must come", () =>
    Effect.gen(function* () {
      const check = yield* Installed.entry(TokenChecks, "dpop")
      const checked = (client: ReturnType<typeof clientWith>, proof?: string) =>
        Effect.isSuccess(
          check({
            client,
            presented: presentedWith({}, { proofs: proof === undefined ? {} : { dpop: proof } }),
          }),
        )

      assert.deepStrictEqual(yield* ruled(undefined), {})
      assert.strictEqual(yield* refusal(undefined, { client: demanding }), "InvalidDpopProof")
      assert.deepStrictEqual(
        yield* Effect.all([checked(clientWith()), checked(demanding), checked(demanding, "any")]),
        [true, false, true],
      )
    }),
  )

  it.effect("for a code is bound to the key that was promised with it", () =>
    Effect.gen(function* () {
      const key = yield* holder()
      const other = yield* holder()
      const promised = key.thumbprint
      const none = yield* refusal(undefined, { promised })
      const wrong = yield* refusal(yield* proofOf(other), { promised })
      const right = yield* ruled(yield* proofOf(key), { promised })
      const refreshed = yield* ruled(yield* proofOf(other), {
        promised,
        grantType: "refresh_token",
      })
      const free = yield* ruled(undefined, { promised, grantType: "refresh_token" })

      assert.deepStrictEqual([none, wrong], ["InvalidDpopProof", "InvalidDpopProof"])
      assert.deepStrictEqual(right, boundTo(promised))
      assert.deepStrictEqual(refreshed, boundTo(other.thumbprint))
      assert.deepStrictEqual(free, {})
    }),
  )

  it.effect("that is bound is confirmed by a proof over it", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const { confirms, scheme } = yield* Installed.entry(ConfirmationKinds, "jkt")
      const key = yield* holder()
      const token = AccessToken.make("a".repeat(43))
      const ath = yield* secrets.hash(token)
      const confirmed = Effect.fnUntraced(function* (
        claims: Readonly<Record<string, Schema.Json>>,
        value = key.thumbprint,
      ) {
        const dpop = yield* proofOf(key, { claims })

        return yield* confirms(value, {
          call: callWith({}, { proofs: { dpop } }),
          scheme: "DPoP",
          token,
          url: TOKEN_URL,
        })
      })
      const bare = yield* confirms(key.thumbprint, {
        call: callWith(),
        scheme: "DPoP",
        token,
        url: TOKEN_URL,
      })
      const answers = yield* Effect.all([
        confirmed({ ath }),
        confirmed({ ath }, "another"),
        confirmed({ ath: "another" }),
        confirmed({}),
        confirmed({ ath, htm: "GET" }),
      ])
      const down = yield* Effect.flip(Failing.during("insert dpop-proofs", confirmed({ ath })))

      assert.strictEqual(scheme, "DPoP")
      assert.isFalse(bare)
      assert.deepStrictEqual(answers, [true, false, false, false, false])
      assert.strictEqual(down._tag, "ServerError")
    }),
  )
})

layer(live())("a request", (it) => {
  const pushed = Effect.fnUntraced(function* (
    proof: string | undefined,
    parameters: Readonly<Record<string, string>> = {},
  ) {
    const prove = yield* Installed.entry(RequestProofs, "dpop")
    const proven = yield* prove({
      call: callWith({}, { proofs: proof === undefined ? {} : { dpop: proof } }),
      url: TOKEN_URL,
      parameters: Given.make({ ...parameters }),
    })

    return Object.fromEntries(Object.entries(proven))
  })

  it.effect("that is pushed with a proof is bound to its key", () =>
    Effect.gen(function* () {
      const key = yield* holder()
      const dpop_jkt = key.thumbprint
      const bound = yield* pushed(yield* proofOf(key), { a: "1" })
      const same = yield* pushed(yield* proofOf(key), { dpop_jkt })
      const other = yield* Effect.flip(pushed(yield* proofOf(key), { dpop_jkt: "another" }))

      assert.deepStrictEqual(yield* pushed(undefined, { a: "1" }), { a: "1" })
      assert.deepStrictEqual(bound, { a: "1", dpop_jkt })
      assert.deepStrictEqual(same, { dpop_jkt })
      assert.strictEqual(other._tag, "InvalidDpopProof")
    }),
  )

  it.effect("may promise a key, by its thumbprint", () =>
    Effect.gen(function* () {
      const kind = yield* Installed.entry(ExtensionKinds, "dpop_jkt")
      const read = (parameters: Readonly<Record<string, string>>) =>
        kind.read({
          client: clientWith(),
          parameters: Given.make({ ...parameters }),
          scopes: [],
        })
      const thumbprint = "t".repeat(43)

      assert.deepStrictEqual(yield* read({ dpop_jkt: thumbprint }), Option.some(thumbprint))
      assert.deepStrictEqual(yield* read({}), Option.none())
      assert.strictEqual((yield* Effect.flip(read({ dpop_jkt: "x" })))._tag, "InvalidRequest")
      assert.isFalse(kind.asksEveryTime)
      assert.deepStrictEqual(kind.describe("x"), [])
    }),
  )

  it.effect("is announced with the algorithms there are", () =>
    Effect.gen(function* () {
      const told = yield* Installed.announced("dpop")

      assert.includeMembers(Object.values(told).flat(), ["ES256", "EdDSA", "PS256", "RS256"])
    }),
  )
})

layer(live({ required: true, algorithms: ["ES256"] }))("where a proof is always needed", (it) => {
  it.effect("no token is given without, or by another algorithm", () =>
    Effect.gen(function* () {
      const check = yield* Installed.entry(TokenChecks, "dpop")
      const checked = yield* Effect.flip(
        check({ client: clientWith(), presented: presentedWith() }),
      )
      const other = yield* refusal(yield* proofOf(yield* holder("EdDSA")))

      assert.strictEqual(checked._tag, "InvalidDpopProof")
      assert.strictEqual(yield* refusal(undefined), "InvalidDpopProof")
      assert.strictEqual(other, "InvalidDpopProof")
      assert.deepStrictEqual(yield* Installed.announced("dpop"), {
        dpop_signing_alg_values_supported: ["ES256"],
      })
    }),
  )
})

layer(live({ nonces: true }))("where a proof must be fresh", (it) => {
  const nonceIn = Effect.fnUntraced(function* (claims: Readonly<Record<string, Schema.Json>> = {}) {
    const error = yield* Effect.flip(ruled(yield* proofOf(yield* holder(), { claims })))

    return Schema.is(DpopNonceRequired)(error) ? error.nonce : error._tag
  })

  const isTaken = Effect.fnUntraced(function* (nonce: string, iat = 0) {
    const proof = yield* proofOf(yield* holder(), { claims: { nonce, iat } })

    return yield* Effect.isSuccess(ruled(proof))
  })

  it.effect("it is told the nonce, which is the same for a while and then another", () =>
    Effect.gen(function* () {
      const nonce = yield* nonceIn()
      const wrong = yield* nonceIn({ nonce: "wrong" })
      const isGood = yield* isTaken(nonce)
      yield* TestClock.setTime(299_000)
      const same = yield* nonceIn({ iat: 299 })
      yield* TestClock.setTime(300_000)
      const next = yield* nonceIn({ iat: 300 })
      const isOldGood = yield* isTaken(nonce, 300)
      const isNewGood = yield* isTaken(next, 300)
      yield* TestClock.setTime(600_000)
      const isOlderGood = yield* isTaken(nonce, 600)
      const isOldStillGood = yield* isTaken(next, 600)
      yield* TestClock.setTime(0)

      assert.match(nonce, /^[A-Za-z0-9_-]{43}$/)
      assert.deepStrictEqual([wrong, same], [nonce, nonce])
      assert.notStrictEqual(next, nonce)
      assert.deepStrictEqual(
        [isGood, isOldGood, isNewGood, isOlderGood, isOldStillGood],
        [true, true, true, false, true],
      )
    }),
  )

  it.effect("its nonce is kept as long as it is taken, and no longer", () =>
    Effect.gen(function* () {
      const records = yield* Records
      yield* records.purge(DateTime.makeUnsafe(10_000_000))
      yield* nonceIn()
      const early = yield* records.purge(DateTime.makeUnsafe(599_000))
      const late = yield* records.purge(DateTime.makeUnsafe(600_000))

      assert.deepStrictEqual([early, late], [0, 1])
    }),
  )

  it.effect("it is not used up when its nonce was wrong", () =>
    Effect.gen(function* () {
      const key = yield* holder()
      const nonce = yield* nonceIn()
      const wrong = yield* refusal(yield* proofOf(key, { claims: { jti: "one" } }))
      const right = yield* Effect.isSuccess(
        ruled(yield* proofOf(key, { claims: { jti: "one", nonce } })),
      )

      assert.strictEqual(wrong, "DpopNonceRequired")
      assert.isTrue(right)
    }),
  )

  describe("and over a token", () => {
    it.effect("it is told the nonce too", () =>
      Effect.gen(function* () {
        const secrets = yield* Secrets
        const { confirms } = yield* Installed.entry(ConfirmationKinds, "jkt")
        const key = yield* holder()
        const token = AccessToken.make("a".repeat(43))
        const dpop = yield* proofOf(key, { claims: { ath: yield* secrets.hash(token) } })
        const error = yield* Effect.flip(
          confirms(key.thumbprint, {
            call: callWith({}, { proofs: { dpop } }),
            scheme: "DPoP",
            token,
            url: TOKEN_URL,
          }),
        )

        assert.strictEqual(error._tag, "TokenNonceRequired")
        assert.deepInclude(error, { nonce: yield* nonceIn() })
      }),
    )
  })

  it.effect("it cannot be while the nonces cannot be kept", () =>
    Effect.gen(function* () {
      const proof = yield* proofOf(yield* holder())
      const tag = yield* Failing.during("find dpop-nonces", refusal(proof))

      assert.strictEqual(tag, "ServerError")
    }),
  )
})
