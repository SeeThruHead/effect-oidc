import * as Totp from "./Totp.ts"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Option, Redacted } from "effect"
import { TestClock } from "effect/testing"

const secret = Redacted.make(new TextEncoder().encode("12345678901234567890"))

layer(BunCrypto.layer)("one-time codes", (it) => {
  it.effect.each([
    [59, "287082"],
    [1_111_111_109, "081804"],
    [1_234_567_890, "005924"],
    [20_000_000_000, "353130"],
  ] as const)(
    "at %s seconds match RFC 6238",
    Effect.fn(function* ([seconds, code]) {
      yield* TestClock.setTime(seconds * 1000)

      assert.strictEqual(yield* Totp.codeNow(secret), code)
    }),
  )

  it.effect("are accepted one step either side, once, and never again", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(90_000)
      const code = yield* Totp.codeNow(secret)
      const check = (lastCounter: number) => Totp.verify({ secret, code, lastCounter })
      const now = yield* check(-1)
      const used = yield* check(Option.getOrThrow(now).counter)
      yield* TestClock.adjust("30 seconds")
      const late = yield* check(-1)
      yield* TestClock.adjust("30 seconds")
      const tooLate = yield* check(-1)

      assert.deepStrictEqual([now, used, late, tooLate].map(Option.isSome), [
        true,
        false,
        true,
        false,
      ])
    }),
  )

  it.effect("are accepted from a clock one step ahead, and no further", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(90_000)
      const code = yield* Totp.codeNow(secret)
      yield* TestClock.setTime(60_000)
      const early = yield* Totp.verify({ secret, code, lastCounter: -1 })
      yield* TestClock.setTime(59_999)
      const tooEarly = yield* Totp.verify({ secret, code, lastCounter: -1 })

      assert.deepStrictEqual([early, tooEarly].map(Option.isSome), [true, false])
    }),
  )

  it.effect("are set up with a URI an app can read", () =>
    Effect.sync(() => {
      const uri = Totp.uri({ secret, issuer: "My ID", account: "ada@example.com" })

      assert.strictEqual(
        Redacted.value(uri),
        "otpauth://totp/My%20ID:ada%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=My+ID",
      )
      assert.strictEqual(Totp.base32(Uint8Array.from([255])), "74")
    }),
  )
})
