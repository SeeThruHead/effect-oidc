import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Schema } from "effect"
import { Digest } from "effect/crypto"
import { GrantId, SecretHash } from "../identifier/Ids.ts"
import { Secrets } from "./Secrets.ts"

layer(Secrets.layer.pipe(Layer.provide(BunCrypto.layer)))("secrets", (it) => {
  it.effect("are made anew each time, of 32 bytes", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const minted = yield* Effect.forEach(Array.from({ length: 50 }), () =>
        secrets.mint((text) => SecretHash.make(text)),
      )

      assert.strictEqual(new Set(minted).size, 50)
      minted.map((secret) => assert.match(secret, /^[A-Za-z0-9_-]{43}$/))
    }),
  )

  it.effect("are hashed with SHA-256", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const hash = yield* secrets.hash("abc")

      assert.strictEqual(hash, "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0")
    }),
  )

  it.effect("have half a hash, as an ID token carries", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const half = yield* secrets.halfHash(Digest.sha256, "abc")
      const longer = yield* secrets.halfHash(Digest.sha512, "abc")

      assert.strictEqual(half, "ungWv48Bz-pBQUDeXa4iIw")
      assert.strictEqual(longer.length, 43)
    }),
  )

  it.effect("are not ids, which are ordered", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const first = yield* secrets.mintId((text) => GrantId.make(text))
      const second = yield* secrets.mintId((text) => GrantId.make(text))

      assert.isTrue(Schema.is(GrantId)(first))
      assert.notStrictEqual(first, second)
    }),
  )
})
