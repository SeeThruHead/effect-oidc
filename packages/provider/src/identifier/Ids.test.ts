import { assert, describe, it } from "@effect/vitest"
import { Exit, Schema } from "effect"
import {
  AccessToken,
  AccountId,
  AuthorizationCode,
  ClientId,
  CodeChallenge,
  CodeVerifier,
  Scope,
  Subject,
} from "./Ids.ts"

const accepts = (schema: Schema.ConstraintDecoder<unknown>, value: unknown): boolean =>
  Exit.isSuccess(Schema.decodeUnknownExit(schema)(value))

const urlSafe = (length: number) =>
  Schema.String.check(Schema.isPattern(new RegExp(`^[A-Za-z0-9_-]{${length}}$`)))

const within = (minimum: number, maximum: number) =>
  Schema.Int.check(Schema.isBetween({ minimum, maximum }))

describe("an identifier", () => {
  it.prop(
    "a secret is exactly 43 URL-safe characters",
    [urlSafe(43), urlSafe(42)],
    ([full, short]) => {
      assert.isTrue(accepts(AuthorizationCode, full))
      assert.isTrue(accepts(CodeChallenge, full))
      assert.isFalse(accepts(AuthorizationCode, short))
      assert.isFalse(accepts(AuthorizationCode, `${full}a`))
    },
  )

  it.prop("a verifier is 43 to 128 unreserved characters", [within(0, 200)], ([length]) => {
    assert.strictEqual(accepts(CodeVerifier, "~".repeat(length)), length >= 43 && length <= 128)
  })

  it.prop("a scope has no space, quote or backslash", [Schema.NonEmptyString], ([text]) => {
    const valid = /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(text)

    assert.strictEqual(accepts(Scope, text), valid)
  })
})

describe("a name", () => {
  it.each([
    ["web", true],
    ["!~", true],
    ["", false],
    ["a b", false],
    [" a", false],
    ["a ", false],
    ["é", false],
    ["aé", false],
    ["x".repeat(255), true],
    ["x".repeat(257), false],
  ])("%o is that of a client, a person and a subject: %s", (value, expected) => {
    assert.deepStrictEqual(
      [ClientId, AccountId, Subject].map((schema) => accepts(schema, value)),
      [expected, expected, expected],
    )
  })

  it("is a little shorter for a person than for a client", () => {
    const long = "x".repeat(256)

    assert.deepStrictEqual(
      [ClientId, AccountId, Subject].map((schema) => accepts(schema, long)),
      [true, false, false],
    )
  })
})

describe("an access token", () => {
  const opaque = "a".repeat(43)

  it.each([
    [opaque, true],
    ["ab.cd.ef", true],
    ["a.b.c", true],
    ["a", false],
    [`${opaque}!`, false],
    [`!${opaque}`, false],
    ["a.b", false],
    ["a.b.c.d", false],
    ["!.b.c", false],
    ["a.!.c", false],
    ["a.b.c!", false],
    ["!a.b.c", false],
    [`${"a".repeat(8000)}.b.${"c".repeat(300)}`, false],
  ])("is %o: %s", (value, expected) => {
    assert.strictEqual(accepts(AccessToken, value), expected)
  })
})
