import { KeyStore } from "../keys/KeyStore.ts"
import { Records } from "../storage/Records.ts"
import { TokenSigner } from "../token/TokenSigner.ts"
import { isDue, publishedKeys, signingKey, type Periods } from "./KeySchedule.ts"
import { RotatingKeys } from "./RotatingKeys.ts"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Exit, Layer, Option, Redacted, Schema } from "effect"
import { Jwks, Jwt } from "effect/jose"
import { TestClock } from "effect/testing"
import * as Failing from "../testing/Failing.ts"
import * as Time from "../testing/Time.ts"

const periods: Periods = {
  announceFor: Duration.hours(1),
  rotateEvery: Duration.days(30),
  keepFor: Duration.hours(2),
}

const wrappingKey = Redacted.make({
  kty: "oct" as const,
  k: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  alg: "dir",
  use: "enc",
})

const Rotating = TokenSigner.layer.pipe(
  Layer.provideMerge(
    RotatingKeys.layer({ ...periods, algorithms: ["ES256", "EdDSA"], wrappingKey }),
  ),
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provideMerge(BunCrypto.layer),
)

const sign = Effect.flatMap(TokenSigner, (signer) =>
  signer.sign({ algorithm: "ES256", type: "JWT", claims: { sub: "ada" } }),
)

const verifies = Effect.fnUntraced(function* (token: string) {
  const { resolve } = yield* KeyStore
  const verified = yield* Effect.exit(
    Jwt.verifyWithKeySet(Schema.JsonObject, token, { algorithms: ["ES256"] }).pipe(
      Effect.provideService(Jwks.Jwks, Jwks.Jwks.of({ resolve })),
    ),
  )

  return Exit.isSuccess(verified)
})

const kidOf = Effect.fnUntraced(function* (token: string) {
  const { protectedHeader } = yield* Jwt.decodeUnverified(token)

  return protectedHeader.kid
})

layer(Rotating)("rotating keys", (test) => {
  test.effect("announces a new key before signing with it, and keeps the old one after", () =>
    Effect.gen(function* () {
      const keys = yield* RotatingKeys
      const store = yield* KeyStore
      const before = yield* sign
      yield* keys.rotate("ES256")
      const announced = yield* store.published
      const during = yield* sign
      yield* TestClock.adjust("1 hour")
      const after = yield* sign
      const stillGood = yield* verifies(before)
      yield* TestClock.adjust("2 hours")
      const gone = yield* verifies(before)
      const good = yield* verifies(after)
      const kids = yield* Effect.all([kidOf(before), kidOf(during), kidOf(after)])

      assert.strictEqual(announced.length, 3)
      assert.strictEqual(kids[0], kids[1])
      assert.notStrictEqual(kids[1], kids[2])
      assert.deepStrictEqual([stillGood, gone, good], [true, false, true])
    }),
  )

  test.effect("has no key for an algorithm it was not given", () =>
    Effect.gen(function* () {
      const store = yield* KeyStore
      const algorithms = yield* store.algorithms
      const error = yield* Effect.flip(store.signing("RS256"))

      assert.deepStrictEqual(algorithms, ["ES256", "EdDSA"])
      assert.strictEqual(error._tag, "NoSigningKey")
    }),
  )

  test.effect("stores no private key in the clear", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const rows = yield* records.tagged("signing-keys", "signing")

      assert.isNotEmpty(rows)
      rows.map(({ value }) => assert.notProperty(value, "d"))
      assert.notInclude(String(rows.map(({ value }) => Object.keys(value ?? {}))), "private")
    }),
  )

  test.effect("rotates on its own when due, outliving a failing store, and drops old keys", () =>
    Effect.gen(function* () {
      const keys = yield* RotatingKeys
      const first = yield* Effect.flatMap(sign, kidOf)
      yield* Failing.during(
        "tagged signing-keys",
        Effect.andThen(TestClock.adjust("6 seconds"), Time.passed(20)),
      )
      yield* TestClock.adjust("30 days")
      yield* Time.passed(90)
      yield* TestClock.adjust("30 days")
      yield* Time.passed(90)
      const last = yield* Effect.flatMap(sign, kidOf)
      const all = yield* keys.all

      assert.notStrictEqual(first, last)
      assert.isAtMost(all.length, 4)
    }),
  )
})

describe("the key schedule", () => {
  const start = DateTime.makeUnsafe(0)

  const Key = Schema.Struct({
    kid: Schema.NonEmptyString,
    algorithm: Schema.Literals(["ES256", "RS256"]),
    hour: Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 48 })),
  })

  const timed = (keys: ReadonlyArray<typeof Key.Type>) =>
    keys.map(({ hour, ...key }) => ({ ...key, activeFrom: DateTime.add(start, { hours: hour }) }))

  const Hours = Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 72 }))

  it.prop(
    "the signing key is always published, and never starts in the future",
    [Schema.Array(Key), Hours],
    ([given, hours]) => {
      const now = DateTime.add(start, { hours })
      const keys = timed(given)
      const signing = signingKey(keys, "ES256", now)
      const published = publishedKeys(keys, now, periods)

      if (Option.isNone(signing)) return

      assert.include(published, signing.value)
      assert.isFalse(DateTime.isGreaterThan(signing.value.activeFrom, now))
    },
  )

  it.prop(
    "a key that could have signed a moment ago is still published",
    [Schema.Array(Key), Hours],
    ([given, hours]) => {
      const now = DateTime.add(start, { hours })
      const keys = timed(given)
      const earlier = signingKey(keys, "ES256", DateTime.add(now, { minutes: -119 }))

      if (Option.isSome(earlier)) assert.include(publishedKeys(keys, now, periods), earlier.value)
    },
  )

  it("of two keys that start together, every server picks the same", () => {
    const both = ["b", "a"].map((kid) => ({ kid, algorithm: "ES256" as const, activeFrom: start }))
    const picked = [both, both.toReversed()].map((keys) =>
      Option.getOrNull(Option.map(signingKey(keys, "ES256", start), ({ kid }) => kid)),
    )

    assert.deepStrictEqual(picked, ["b", "b"])
  })

  it.prop("rotating makes it not due", [Schema.Array(Key), Hours], ([given, hours]) => {
    const now = DateTime.add(start, { hours: hours + 48 })
    const made = {
      kid: "new",
      algorithm: "ES256" as const,
      activeFrom: DateTime.addDuration(now, periods.announceFor),
    }

    assert.isFalse(isDue([...timed(given), made], "ES256", now, periods))
  })
})
