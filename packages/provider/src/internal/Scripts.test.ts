import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { Digest } from "effect/crypto"
import { Base64 } from "effect/encoding"
import * as Scripts from "./Scripts.ts"

describe("an inline script", () => {
  it.effect.each(Object.entries(Scripts))(
    "%s is allowed by the digest of what it says",
    Effect.fn(function* ([, { code, source }]) {
      const digest = yield* Digest.Digest
      const hash = yield* digest.digest(Digest.sha256, new TextEncoder().encode(code))

      assert.strictEqual(source, `'sha256-${Base64.encode(hash)}'`)
    }, Effect.provide(BunCrypto.layer)),
  )
})
