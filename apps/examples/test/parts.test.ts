import { KeyStore } from "@effect-oidc/provider/keys/KeyStore"
import { Records } from "@effect-oidc/provider/storage/Records"
import { BunCrypto } from "@effect/platform-bun"
import { assert, it, layer } from "@effect/vitest"
import { ConfigProvider, DateTime, Effect, Layer, Redacted, Schema } from "effect"
import { HttpRouter, HttpServer } from "effect/http"
import { Jwk, Jwks, Jwt } from "effect/jose"
import * as Api from "../src/api/Api.ts"
import * as Stored from "../src/stored/Stored.ts"

const env = ConfigProvider.fromEnv({
  env: { DATABASE_FILE: ":memory:", WRAPPING_KEY: "A".repeat(43) },
})

layer(
  Stored.layer.pipe(Layer.provide(ConfigProvider.layer(env)), Layer.provideMerge(BunCrypto.layer)),
)("the stored example", (test) => {
  test.effect("has a database, and a key to sign with", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const keys = yield* KeyStore
      const algorithms = yield* keys.algorithms
      const nothing = yield* records.find({ table: "none", key: "none" })

      assert.deepStrictEqual([...algorithms], ["ES256"])
      assert.strictEqual(nothing._tag, "None")
    }),
  )
})

const policy = { issuer: "https://id.example", audience: "https://mail.example" }

it.live("the API example takes only its own tokens, and only with the scope", () =>
  Effect.gen(function* () {
    const pair = yield* Jwk.generateKeyPair({ algorithm: "ES256", kid: "k" })
    const signing = yield* Jwk.importPrivate(pair.privateKey, "ES256")
    const { handler } = HttpRouter.toWebHandler(
      Api.layer(policy).pipe(
        Layer.provide(Jwks.layerLocal({ keys: [pair.publicKey] })),
        Layer.provide(BunCrypto.layer),
        Layer.provide(HttpServer.layerServices),
      ),
    )
    const now = yield* DateTime.now
    const good: Readonly<Record<string, Schema.Json>> = {
      iss: policy.issuer,
      aud: policy.audience,
      sub: "ada",
      scope: "openid mail:read",
      exp: Math.floor(DateTime.toEpochMillis(now) / 1000) + 60,
    }

    const ask = Effect.fnUntraced(function* (
      changes: Readonly<Record<string, Schema.Json>>,
      typ = "at+jwt",
    ) {
      const token = yield* Jwt.sign(Schema.JsonObject, { ...good, ...changes }, signing, { typ })
      const request = new Request("https://mail.example/mail", {
        headers: { authorization: `Bearer ${Redacted.value(token)}` },
      })
      const reply = yield* Effect.promise(() => handler(request))

      return reply.status
    })

    const statuses = yield* Effect.all([
      ask({}),
      ask({ scope: "openid" }),
      ask({ aud: "https://files.example" }),
      ask({ iss: "https://other.example" }),
      ask({ exp: 1 }),
      ask({}, "JWT"),
    ])
    const bare = yield* Effect.promise(() => handler(new Request("https://mail.example/mail")))

    assert.deepStrictEqual(statuses, [200, 403, 401, 401, 401, 401])
    assert.strictEqual(bare.status, 401)
  }).pipe(Effect.provide(BunCrypto.layer)),
)
