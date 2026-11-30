import { assert, describe, layer } from "@effect/vitest"
import { Effect } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import {
  basic,
  bearer,
  claimsOf,
  codeIn,
  consented,
  exchange,
  refresh,
  signIn,
  tokens,
  tokensIn,
  web,
} from "../support/Flow.ts"
import { callback, issuer, otherSecret, secret } from "../support/Provider.ts"

const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

const pkce = { code_challenge: challenge, code_challenge_method: "S256" }

layer(siteLayer())("tokens", (it) => {
  describe("exchanging a code", () => {
    it.effect("gives an access token and a signed ID token about the person", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { nonce: "the-nonce", scope: "openid email" })
        const answered = yield* exchange(ada, codeIn(reply))
        const { id_token, scope } = yield* tokensIn(answered.json)
        const claims = yield* claimsOf(id_token)

        assert.strictEqual(answered.headers.get("cache-control"), "no-store")
        assert.strictEqual(scope, "openid email")
        assert.include(claims, {
          iss: issuer,
          sub: "ada",
          aud: "web",
          nonce: "the-nonce",
          acr: "1",
        })
        assert.notProperty(claims, "email")
      }),
    )

    it.effect("gives no ID token without the openid scope", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { id_token } = yield* tokens(ada, { scope: "email" })

        assert.isUndefined(id_token)
      }),
    )

    it.effect("gives no refresh token unless offline access was consented to", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const without = yield* tokens(ada, { scope: "openid offline_access" })

        assert.isUndefined(without.refresh_token)
      }),
    )

    it.effect("drops offline access for a client that may not refresh", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { client_id: "online", scope: "openid offline_access" })
        const answered = yield* exchange(ada, codeIn(reply), {}, basic("online", secret))
        const { refresh_token, scope } = yield* tokensIn(answered.json)

        assert.isUndefined(refresh_token)
        assert.strictEqual(scope, "openid")
      }),
    )

    it.effect("adds the claims asked for by name to the ID token", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { id_token } = yield* tokens(ada, {
          claims: `{"id_token":{"department":{"essential":true},"sub":null}}`,
        })
        const claims = yield* claimsOf(id_token)

        assert.include(claims, { department: "engines", sub: "ada" })
      }),
    )

    it.effect("works once, and a second use ends the tokens of the first", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada))
        const first = yield* exchange(ada, code)
        const { access_token } = yield* tokensIn(first.json)
        const second = yield* exchange(ada, code)
        const info = yield* ada.get("/userinfo", bearer(access_token))

        assert.strictEqual(second.status, 400)
        assert.include(second.json, { error: "invalid_grant" })
        assert.strictEqual(info.status, 401)
      }),
    )

    it.effect("fails after its lifetime", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada))
        yield* TestClock.adjust("60 seconds")
        const reply = yield* exchange(ada, code)

        assert.include(reply.json, { error: "invalid_grant" })
      }),
    )

    it.effect("fails for another client, another redirect URI or an unknown code", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada))
        const replies = yield* Effect.all([
          exchange(ada, code, {}, basic("other", otherSecret)),
          exchange(ada, code, { redirect_uri: `${callback}?kept=1` }),
          exchange(ada, "a".repeat(43)),
          exchange(ada, "short"),
        ])
        const rightful = yield* exchange(ada, code)

        replies.map((reply) => assert.include(reply.json, { error: "invalid_grant" }))
        assert.strictEqual(rightful.status, 200)
      }),
    )

    it.effect("needs the verifier of its challenge", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada, pkce))
        const missing = yield* exchange(ada, code)
        const wrong = yield* exchange(ada, code, { code_verifier: "b".repeat(43) })
        const right = yield* exchange(ada, code, { code_verifier: verifier })

        assert.include(missing.json, { error: "invalid_grant" })
        assert.include(wrong.json, { error: "invalid_grant" })
        assert.strictEqual(right.status, 200)
      }),
    )

    it.effect("refuses a verifier for a code that had no challenge", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada))
        const reply = yield* exchange(ada, code, { code_verifier: verifier })

        assert.include(reply.json, { error: "invalid_grant" })
      }),
    )

    it.effect("fails when a required parameter is missing", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.post("/token", { grant_type: "authorization_code" }, web)

        assert.include(reply.json, { error: "invalid_request" })
      }),
    )

    it.effect("reports a signing key the provider does not have as its own failure", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada, { client_id: "unsigned" }))
        const reply = yield* exchange(ada, code, {}, basic("unsigned", secret))

        assert.strictEqual(reply.status, 500)
        assert.include(reply.json, { error: "server_error" })
      }),
    )
  })

  describe("refreshing", () => {
    it.effect("gives new tokens, a new refresh token, and an ID token without the nonce", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const first = yield* consented(ada)
        const reply = yield* refresh(ada, first.refresh_token ?? "")
        const second = yield* tokensIn(reply.json)
        const claims = yield* claimsOf(second.id_token)

        assert.notStrictEqual(first.refresh_token, second.refresh_token)
        assert.notStrictEqual(first.access_token, second.access_token)
        assert.notProperty(claims, "nonce")
        assert.strictEqual(claims["sub"], "ada")
      }),
    )

    it.effect("narrows the scope when asked, and never widens it", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const first = yield* consented(ada)
        const wider = yield* refresh(ada, first.refresh_token ?? "", { scope: "openid phone" })
        const narrower = yield* refresh(ada, first.refresh_token ?? "", { scope: "email" })
        const { scope } = yield* tokensIn(narrower.json)

        assert.include(wider.json, { error: "invalid_scope" })
        assert.strictEqual(scope, "email")
      }),
    )

    it.effect("a rotated token used again ends the whole chain", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const first = yield* consented(ada)
        const second = yield* tokensIn((yield* refresh(ada, first.refresh_token ?? "")).json)
        const reused = yield* refresh(ada, first.refresh_token ?? "")
        const after = yield* refresh(ada, second.refresh_token ?? "")
        const info = yield* ada.get("/userinfo", bearer(second.access_token))

        assert.include(reused.json, { error: "invalid_grant" })
        assert.include(after.json, { error: "invalid_grant" })
        assert.strictEqual(info.status, 401)
      }),
    )

    it.effect("fails for another client, an unknown token and after the chain's lifetime", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { refresh_token = "" } = yield* consented(ada)
        const other = yield* refresh(ada, refresh_token, {}, basic("other", otherSecret))
        const unknown = yield* refresh(ada, "a".repeat(43))
        const malformed = yield* refresh(ada, "short")
        yield* TestClock.adjust("14 days")
        const late = yield* refresh(ada, refresh_token)

        ;[other, unknown, malformed, late].map((reply) =>
          assert.include(reply.json, { error: "invalid_grant" }),
        )
      }),
    )
  })

  describe("client authentication", () => {
    const grant = { grant_type: "authorization_code", code: "a".repeat(43), redirect_uri: callback }

    it.effect.each([
      ["no credentials", {}, {}],
      ["a wrong secret", {}, basic("web", "wrong")],
      ["an unknown client", {}, basic("nobody", secret)],
      ["an impossible client", {}, basic("not valid", secret)],
      ["a header that is not Basic", {}, { authorization: "Basic !!!" }],
      ["a header without a separator", {}, { authorization: `Basic ${btoa("web")}` }],
      ["a header with a bad escape", {}, basic("%E0%A4%A", secret)],
      [
        "the body where the client uses the header",
        { client_id: "web", client_secret: secret },
        {},
      ],
      ["a secret from a public client", {}, basic("native", "x")],
      ["no secret from a confidential client", { client_id: "web" }, {}],
      ["two different clients", { client_id: "other" }, web],
    ] as const)(
      "%s is refused",
      Effect.fn(function* ([, form, headers]) {
        const ada = yield* visitor
        const reply = yield* ada.post("/token", { ...grant, ...form }, { ...headers })

        assert.strictEqual(reply.status, 401)
        assert.include(reply.json, { error: "invalid_client" })
        assert.include(reply.headers.get("www-authenticate") ?? "", "Basic")
      }),
    )

    it.effect("two methods at once are refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.post(
          "/token",
          { ...grant, client_id: "web", client_secret: secret },
          web,
        )

        assert.include(reply.json, { error: "invalid_request" })
      }),
    )

    it.effect("a client may send its secret in the body when registered to", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = codeIn(yield* signIn(ada, { client_id: "posted" }))
        const reply = yield* exchange(ada, code, { client_id: "posted", client_secret: secret }, {})

        assert.strictEqual(reply.status, 200)
      }),
    )

    it.effect("a grant type must exist and be allowed to the client", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const none = yield* ada.post("/token", {}, web)
        const unknown = yield* ada.post("/token", { grant_type: "magic" }, web)
        const refused = yield* refresh(ada, "x", {}, basic("limited", secret))

        assert.include(none.json, { error: "invalid_request" })
        assert.include(unknown.json, { error: "unsupported_grant_type" })
        assert.include(refused.json, { error: "unauthorized_client" })
      }),
    )
  })

  describe("a native app", () => {
    const native = { client_id: "native", redirect_uri: "http://127.0.0.1:51004/callback", ...pkce }

    it.effect("uses any loopback port, no secret, and gets a refresh token", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { ...native, scope: "openid offline_access" })
        const answered = yield* exchange(
          ada,
          codeIn(reply),
          { client_id: "native", redirect_uri: native.redirect_uri, code_verifier: verifier },
          {},
        )
        const { refresh_token } = yield* tokensIn(answered.json)

        assert.strictEqual(reply.location.port, "51004")
        assert.isDefined(refresh_token)
      }),
    )

    it.effect("uses its private-use scheme", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { ...native, redirect_uri: "com.example.app:/callback" })

        assert.strictEqual(reply.location.protocol, "com.example.app:")
        assert.notStrictEqual(codeIn(reply), "")
      }),
    )

    it.effect("cannot leave the challenge out", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, native).pipe(
          Effect.andThen(
            ada.get(
              `/authorize?client_id=native&response_type=code&scope=openid&redirect_uri=com.example.app:/callback`,
            ),
          ),
        )

        assert.strictEqual(reply.location.searchParams.get("error"), "invalid_request")
      }),
    )

    it.effect("cannot use a loopback path or scheme it did not register", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const path = yield* ada.get(
          "/authorize?client_id=native&response_type=code&redirect_uri=http://127.0.0.1:1/other",
        )
        const scheme = yield* ada.get(
          "/authorize?client_id=native&response_type=code&redirect_uri=https://127.0.0.1/callback",
        )

        assert.strictEqual(path.status, 400)
        assert.strictEqual(scheme.status, 400)
      }),
    )
  })
})
