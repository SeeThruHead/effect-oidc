import { assert, it } from "@effect/vitest"
import { Redacted } from "effect"
import { Base64Url } from "effect/encoding"
import { isRandom } from "./WrappingKey.ts"

const encoded = (bytes: ReadonlyArray<number>) =>
  Redacted.make(Base64Url.encode(Uint8Array.from(bytes)))

const counting = (length: number) => Array.from({ length }, (_, index) => index)

it.each([
  ["32 bytes of many kinds", encoded(counting(32)), true],
  ["too short", encoded(counting(31)), false],
  ["too long", encoded(counting(33)), false],
  ["the same byte over and over", encoded(counting(32).map(() => 0)), false],
  ["a few bytes over and over", encoded(counting(32).map((index) => index % 7)), false],
  ["not base64url", Redacted.make("a wrapping key!"), false],
] as const)("a wrapping key of %s is one to use: %s", (_, key, isOne) => {
  assert.strictEqual(isRandom(key), isOne)
})
