import { scopeClaims } from "@effect-oidc/provider/account/Claims"
import { Scope } from "@effect-oidc/provider/identifier/Ids"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import { bearer, tokens } from "../support/Flow.ts"
import { issuer } from "../support/Provider.ts"

const decodeKeys = Schema.decodeUnknownEffect(
  Schema.Struct({ keys: Schema.Array(Schema.Struct({ alg: Schema.String })) }),
)

layer(siteLayer())("userinfo", (it) => {
  it.effect("gives the claims of the granted scopes and no others", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { access_token } = yield* tokens(ada, { scope: "openid email" })
      const reply = yield* ada.get("/userinfo", bearer(access_token))

      assert.deepStrictEqual(reply.json, {
        sub: "ada",
        email: "ada@example.com",
        email_verified: true,
      })
    }),
  )

  it.effect("gives the claims asked for by name", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { access_token } = yield* tokens(ada, {
        claims: `{"userinfo":{"name":{"essential":true}}}`,
      })
      const reply = yield* ada.get("/userinfo", bearer(access_token))

      assert.deepStrictEqual(reply.json, { sub: "ada", name: "Ada Lovelace" })
    }),
  )

  it.effect("takes the token in a form post too, but not in both places or the query", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { access_token } = yield* tokens(ada)
      const posted = yield* ada.post("/userinfo", { access_token })
      const both = yield* ada.post("/userinfo", { access_token }, bearer(access_token))
      const repeated = yield* ada.send("/userinfo", {
        method: "POST",
        body: new URLSearchParams([
          ["access_token", access_token],
          ["access_token", access_token],
        ]),
      })

      assert.deepStrictEqual(posted.json, { sub: "ada" })
      assert.include(both.json, { error: "invalid_request" })
      assert.include(repeated.json, { error: "invalid_request" })
    }),
  )

  it.effect("leaves out acr values when none are configured", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.get("/.well-known/openid-configuration")

      assert.notProperty(reply.json, "acr_values_supported")
    }),
  )

  it("gives nothing for a scope that is no longer configured", () => {
    assert.deepStrictEqual(scopeClaims([Scope.make("gone")], {}), [])
  })

  it.effect("never reads a token from the query", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { access_token } = yield* tokens(ada)
      const reply = yield* ada.get(`/userinfo?access_token=${access_token}`)

      assert.strictEqual(reply.status, 401)
    }),
  )

  describe("refuses", () => {
    it.effect("a missing token with a bare challenge", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get("/userinfo")

        assert.strictEqual(reply.status, 401)
        assert.strictEqual(reply.headers.get("www-authenticate"), "Bearer")
        assert.deepStrictEqual(reply.json, {})
      }),
    )

    it.effect("an unknown, malformed or expired token", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token } = yield* tokens(ada)
        const unknown = yield* ada.get("/userinfo", bearer("a".repeat(43)))
        const malformed = yield* ada.get("/userinfo", bearer("short"))
        yield* TestClock.adjust("1 hour")
        const expired = yield* ada.get("/userinfo", bearer(access_token))

        ;[unknown, malformed, expired].map((reply) => {
          assert.strictEqual(reply.status, 401)
          assert.include(reply.json, { error: "invalid_token" })
        })
      }),
    )

    it.effect("a token without the openid scope", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token } = yield* tokens(ada, { scope: "email" })
        const reply = yield* ada.get("/userinfo", bearer(access_token))

        assert.strictEqual(reply.status, 403)
        assert.include(reply.headers.get("www-authenticate") ?? "", "insufficient_scope")
      }),
    )
  })
})

layer(siteLayer({ acrValues: ["1"], scopes: { openid: ["sub"], email: ["email"] } }))(
  "discovery",
  (it) => {
    it.effect("describes what is installed", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get("/.well-known/openid-configuration")

        assert.include(reply.headers.get("cache-control") ?? "", "public")
        assert.deepInclude(reply.json, {
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          userinfo_endpoint: `${issuer}/userinfo`,
          jwks_uri: `${issuer}/jwks`,
          grant_types_supported: ["authorization_code", "refresh_token", "implicit"],
          response_types_supported: [
            "code",
            "id_token",
            "id_token token",
            "code id_token",
            "code token",
            "code id_token token",
          ],
          response_modes_supported: ["query", "fragment", "form_post"],
          code_challenge_methods_supported: ["S256"],
          scopes_supported: ["openid", "email"],
          claims_supported: ["sub", "email"],
          acr_values_supported: ["1"],
          id_token_signing_alg_values_supported: ["RS256", "ES384", "EdDSA"],
          token_endpoint_auth_methods_supported: [
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
            "none",
          ],
        })
      }),
    )

    it.effect("publishes one public key per algorithm and no private part", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get("/jwks")

        const { keys } = yield* decodeKeys(reply.json)

        assert.deepStrictEqual(
          keys.map(({ alg }) => alg),
          ["RS256", "ES384", "EdDSA"],
        )
        assert.notInclude(reply.body, `"d":`)
      }),
    )
  },
)
