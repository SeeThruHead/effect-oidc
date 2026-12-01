import { assert, describe, layer } from "@effect/vitest"
import { Effect } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import { basic, bearer, consented, refresh, tokens, web } from "../support/Flow.ts"
import { issuer, otherSecret } from "../support/Provider.ts"

const other = basic("other", otherSecret)

layer(siteLayer())("token state", (it) => {
  describe("introspection", () => {
    it.effect("describes an access token to its client", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token } = yield* tokens(ada, { scope: "openid email" })
        const reply = yield* ada.post("/introspect", { token: access_token }, web)

        assert.include(reply.json, {
          active: true,
          scope: "openid email",
          client_id: "web",
          sub: "ada",
          iss: issuer,
          token_type: "Bearer",
        })
      }),
    )

    it.effect("describes a refresh token, whose life is the chain's", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { refresh_token = "" } = yield* consented(ada)
        const reply = yield* ada.post("/introspect", { token: refresh_token }, web)

        assert.include(reply.json, { active: true, client_id: "web" })
        assert.notProperty(reply.json, "token_type")
      }),
    )

    it.effect("says only inactive for unknown, malformed, expired or another client's tokens", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token } = yield* tokens(ada)
        const ask = (token: string, headers = web) => ada.post("/introspect", { token }, headers)
        const replies = yield* Effect.all([
          ask("a".repeat(43)),
          ask("short"),
          ask(access_token, other),
        ])
        yield* TestClock.adjust("1 hour")
        const expired = yield* ask(access_token)

        ;[...replies, expired].map((reply) => assert.deepStrictEqual(reply.json, { active: false }))
      }),
    )

    it.effect("is refused to public and unknown clients", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const pub = yield* ada.post("/introspect", { token: "x", client_id: "native" })
        const unknown = yield* ada.post("/introspect", { token: "x" })
        const empty = yield* ada.post("/introspect", {}, web)

        assert.include(pub.json, { error: "unauthorized_client" })
        assert.include(unknown.json, { error: "invalid_client" })
        assert.include(empty.json, { error: "invalid_request" })
      }),
    )
  })

  describe("revocation", () => {
    it.effect("of an access token ends only that token", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token, refresh_token = "" } = yield* consented(ada)
        const reply = yield* ada.post("/revoke", { token: access_token }, web)
        const info = yield* ada.get("/userinfo", bearer(access_token))
        const renewed = yield* refresh(ada, refresh_token)

        assert.strictEqual(reply.status, 200)
        assert.strictEqual(info.status, 401)
        assert.strictEqual(renewed.status, 200)
      }),
    )

    it.effect("of a refresh token ends the whole grant", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token, refresh_token = "" } = yield* consented(ada)
        yield* ada.post("/revoke", { token: refresh_token }, web)
        const info = yield* ada.get("/userinfo", bearer(access_token))
        const renewed = yield* refresh(ada, refresh_token)

        assert.strictEqual(info.status, 401)
        assert.include(renewed.json, { error: "invalid_grant" })
      }),
    )

    it.effect("by another client, or of nothing, answers the same and changes nothing", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token, refresh_token = "" } = yield* consented(ada)
        const replies = yield* Effect.all([
          ada.post("/revoke", { token: access_token }, other),
          ada.post("/revoke", { token: refresh_token }, other),
          ada.post("/revoke", { token: "short" }, web),
        ])
        const info = yield* ada.get("/userinfo", bearer(access_token))

        replies.map((reply) => assert.strictEqual(reply.status, 200))
        assert.strictEqual(info.status, 200)
      }),
    )

    it.effect("needs a client and a token", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const unknown = yield* ada.post("/revoke", { token: "x" })
        const empty = yield* ada.post("/revoke", {}, web)

        assert.include(unknown.json, { error: "invalid_client" })
        assert.include(empty.json, { error: "invalid_request" })
      }),
    )
  })

  it.effect("the metadata names both endpoints", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.get("/.well-known/openid-configuration")

      assert.include(reply.json, {
        introspection_endpoint: `${issuer}/introspect`,
        revocation_endpoint: `${issuer}/revoke`,
        end_session_endpoint: `${issuer}/end-session`,
        check_session_iframe: `${issuer}/check-session`,
        backchannel_logout_supported: true,
        frontchannel_logout_session_supported: true,
      })
    }),
  )
})
