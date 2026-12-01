import { assert, describe, it } from "@effect/vitest"
import { Exit, Schema } from "effect"
import { AuthorizationCode, CodeChallenge, CodeVerifier, Scope } from "./Ids.ts"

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
