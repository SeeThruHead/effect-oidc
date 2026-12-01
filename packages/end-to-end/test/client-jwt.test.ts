import type { ClaimSet } from "@effect-oidc/provider/account/Claims"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Ref } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor, type Visitor } from "../support/Browser.ts"
import { authorizeUrl, codeIn, exchange, interactionOf, signIn } from "../support/Flow.ts"
import { callback, issuer } from "../support/Provider.ts"
import { Receiver, fetches, publish } from "@effect-oidc/provider/testing/Receiver"
import { asserted, assertionFor, keyPair, register, signed } from "../support/Registered.ts"

const registerWithKey = Effect.fnUntraced(function* (ada: Visitor, metadata: ClaimSet = {}) {
  const { jwks, signing } = yield* keyPair("k1")
  const { client_id } = yield* register(ada, {
    token_endpoint_auth_method: "private_key_jwt",
    jwks,
    ...metadata,
  })

  return { client_id, signing, jwks }
})

const tokenRequest = (
  ada: Visitor,
  token: string,
  changes: Readonly<Record<string, string>> = {},
) => ada.post("/token", { grant_type: "magic", ...asserted(token), ...changes })

const requestUrl = (client_id: string, request: string) =>
  authorizeUrl({ client_id, request, redirect_uri: undefined, state: undefined })

const claims = (client_id: string): ClaimSet => ({
  iss: client_id,
  aud: issuer,
  exp: 60,
  client_id,
  response_type: "code",
  redirect_uri: callback,
  state: "signed-state",
  max_age: 100,
  claims: { userinfo: { name: null } },
})

const isAccepted = { error: "unsupported_grant_type" }

const isRefused = { error: "invalid_client" }

layer(siteLayer())("client JWTs", (it) => {
  describe("private_key_jwt", () => {
    it.effect("exchanges a code", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, signing } = yield* registerWithKey(ada)
        const consent = yield* signIn(ada, { client_id })
        const reply = yield* ada.post(`${interactionOf(consent)}/consent`, { scope: "openid" })
        const token = yield* assertionFor(signing, client_id)
        const answered = yield* exchange(ada, codeIn(reply), asserted(token), {})

        assert.strictEqual(answered.status, 200)
      }),
    )

    it.effect("takes the token endpoint as audience, and the client id beside it", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, signing } = yield* registerWithKey(ada)
        const token = yield* assertionFor(signing, client_id, { aud: [`${issuer}/token`] })
        const reply = yield* tokenRequest(ada, token, { client_id })

        assert.include(reply.json, isAccepted)
      }),
    )

    it.effect("uses each assertion once", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, signing } = yield* registerWithKey(ada)
        const token = yield* assertionFor(signing, client_id)
        const first = yield* tokenRequest(ada, token)
        const second = yield* tokenRequest(ada, token)

        assert.include(first.json, isAccepted)
        assert.include(second.json, isRefused)
      }),
    )

    it.effect.each([
      ["another issuer", { iss: "someone" }],
      ["another audience", { aud: "https://elsewhere.example" }],
      ["no id", { jti: "" }],
      ["an expiry in the past", { exp: -31 }],
      ["an expiry too far away", { exp: 3700 }],
      ["a start in the future", { nbf: 60 }],
    ] as const)(
      "with %s is refused",
      Effect.fn(function* ([, changes]) {
        const ada = yield* visitor
        const { client_id, signing } = yield* registerWithKey(ada)
        const token = yield* assertionFor(signing, client_id, { ...changes })
        const reply = yield* tokenRequest(ada, token)

        assert.include(reply.json, isRefused)
      }),
    )

    it.effect("by another key, another algorithm or another kind of client is refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id } = yield* registerWithKey(ada)
        const limited = yield* registerWithKey(ada, { token_endpoint_auth_signing_alg: "RS256" })
        const stranger = yield* keyPair("k1")
        const { client_id: secretClient } = yield* register(ada)
        const tokens = yield* Effect.all([
          assertionFor(stranger.signing, client_id),
          assertionFor(limited.signing, limited.client_id),
          assertionFor(stranger.signing, secretClient),
          assertionFor(stranger.signing, "nobody"),
        ])
        const replies = yield* Effect.forEach(tokens, (token) => tokenRequest(ada, token))
        const garbage = yield* tokenRequest(ada, "not.a-jwt")
        const flat = yield* tokenRequest(ada, "flat")
        const kind = yield* tokenRequest(ada, tokens[0], { client_assertion_type: "magic" })

        ;[...replies, garbage, flat, kind].map((reply) => assert.include(reply.json, isRefused))
      }),
    )

    it.effect("reads keys from jwks_uri once, and again for a key it has not seen", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const jwks_uri = "https://keys.example/jwks"
        const one = yield* keyPair("one")
        const two = yield* keyPair("two")
        yield* publish(jwks_uri, JSON.stringify(one.jwks))
        const { client_id } = yield* register(ada, {
          token_endpoint_auth_method: "private_key_jwt",
          jwks_uri,
        })
        const ask = Effect.fnUntraced(function* (key: typeof one.signing, jti: string) {
          const token = yield* assertionFor(key, client_id, { jti })

          return yield* tokenRequest(ada, token)
        })
        const first = yield* ask(one.signing, "a")
        const again = yield* ask(one.signing, "b")
        const beforeRotation = yield* fetches(jwks_uri)
        yield* publish(jwks_uri, JSON.stringify(two.jwks))
        const rotated = yield* ask(two.signing, "c")
        const old = yield* ask(one.signing, "d")

        assert.include(first.json, isAccepted)
        assert.include(again.json, isAccepted)
        assert.strictEqual(beforeRotation, 1)
        assert.include(rotated.json, isAccepted)
        assert.include(old.json, isRefused)
      }),
    )

    it.effect("is refused when the keys cannot be fetched, read or are too large", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { statuses } = yield* Receiver
        const { signing } = yield* keyPair("k")
        const ask = Effect.fnUntraced(function* (name: string, page: string, status: number) {
          const jwks_uri = `https://keys.example/${name}`
          yield* publish(jwks_uri, page)
          yield* Ref.set(statuses, status)
          const { client_id } = yield* register(ada, {
            token_endpoint_auth_method: "private_key_jwt",
            jwks_uri,
          })
          const token = yield* assertionFor(signing, client_id)
          const reply = yield* tokenRequest(ada, token)
          yield* Ref.set(statuses, 200)

          return reply
        })
        const replies = yield* Effect.all([
          ask("down", "{}", 500),
          ask("broken", "{", 200),
          ask("large", "x".repeat(200_000), 200),
        ])

        replies.map((reply) => assert.include(reply.json, isRefused))
      }),
    )
  })

  describe("request objects", () => {
    it.effect("supply the parameters of the request", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, signing } = yield* registerWithKey(ada)
        const request = yield* signed(signing, claims(client_id))
        const asked = yield* ada.get(requestUrl(client_id, request))
        const reply = yield* ada.post(`${interactionOf(asked)}/deny`, {})

        assert.strictEqual(reply.location.searchParams.get("state"), "signed-state")
      }),
    )

    it.effect("win over the query", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, signing } = yield* registerWithKey(ada)
        const request = yield* signed(signing, claims(client_id))
        const asked = yield* ada.get(authorizeUrl({ client_id, request, state: "plain" }))
        const reply = yield* ada.post(`${interactionOf(asked)}/deny`, {})

        assert.strictEqual(reply.location.searchParams.get("state"), "signed-state")
      }),
    )

    it.effect("that are wrong go back as invalid_request_object", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, signing } = yield* registerWithKey(ada)
        const limited = yield* registerWithKey(ada, { request_object_signing_alg: "RS256" })
        const stranger = yield* keyPair("k1")
        const base = claims(client_id)
        const objects = yield* Effect.all([
          signed(stranger.signing, base),
          signed(signing, { ...base, iss: "someone" }),
          signed(signing, { ...base, client_id: "someone" }),
          signed(signing, { ...base, aud: "https://elsewhere.example" }),
          signed(signing, { ...base, exp: 0 }),
          signed(signing, { ...base, nbf: 60 }),
          signed(signing, { ...base, response_type: "id_token" }),
        ])
        const replies = yield* Effect.forEach(objects, (request) =>
          ada.get(authorizeUrl({ client_id, request })),
        )
        const own = yield* signed(limited.signing, claims(limited.client_id))
        const algorithm = yield* ada.get(
          authorizeUrl({ client_id: limited.client_id, request: own }),
        )
        const both = yield* ada.get(
          authorizeUrl({ client_id, request: own, request_uri: "https://a.example" }),
        )

        ;[...replies, algorithm, both].map((reply) =>
          assert.strictEqual(reply.location.searchParams.get("error"), "invalid_request_object"),
        )
      }),
    )

    it.effect("need no audience, expiry or issuer", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, signing } = yield* registerWithKey(ada)
        const request = yield* signed(signing, { redirect_uri: callback, state: "bare" })
        const asked = yield* ada.get(requestUrl(client_id, request))
        const reply = yield* ada.post(`${interactionOf(asked)}/deny`, {})

        assert.strictEqual(reply.location.searchParams.get("state"), "bare")
      }),
    )

    it.effect("by reference come only from registered addresses", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const uri = "https://app.example/request.jwt"
        const hashed = `${uri}#abc`
        const { client_id, signing } = yield* registerWithKey(ada, {
          request_uris: [hashed, "https://app.example/missing"],
        })
        const request = yield* signed(signing, claims(client_id))
        yield* publish(uri, `${request}\n`)
        const asked = yield* ada.get(authorizeUrl({ client_id, request_uri: hashed }))
        const reply = yield* ada.post(`${interactionOf(asked)}/deny`, {})
        const unregistered = yield* ada.get(authorizeUrl({ client_id, request_uri: uri }))
        const { statuses } = yield* Receiver
        yield* Ref.set(statuses, 404)
        const missing = yield* ada.get(
          authorizeUrl({ client_id, request_uri: "https://app.example/missing" }),
        )
        yield* Ref.set(statuses, 200)

        assert.strictEqual(reply.location.searchParams.get("state"), "signed-state")
        assert.strictEqual(unregistered.location.searchParams.get("error"), "invalid_request_uri")
        assert.strictEqual(missing.location.searchParams.get("error"), "invalid_request_uri")
      }),
    )

    it.effect("by reference inside the network are never fetched", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get(
          authorizeUrl({ client_id: "inside", request_uri: "https://192.168.0.1/r" }),
        )
        const tried = yield* fetches("https://192.168.0.1/r")

        assert.strictEqual(reply.location.searchParams.get("error"), "invalid_request_uri")
        assert.strictEqual(tried, 0)
      }),
    )

    it.effect("of a client without keys are refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { signing } = yield* keyPair("k")
        const request = yield* signed(signing, {})
        const none = yield* ada.get(authorizeUrl({ request }))
        const muddled = yield* ada.get(authorizeUrl({ client_id: "muddled", request }))
        const uri = yield* ada.get(
          authorizeUrl({ client_id: "muddled", request_uri: "https://a.example" }),
        )

        assert.strictEqual(uri.location.searchParams.get("error"), "invalid_request_uri")
        assert.strictEqual(none.location.searchParams.get("error"), "invalid_request_object")
        assert.strictEqual(muddled.location.searchParams.get("error"), "invalid_request_object")
      }),
    )
  })

  describe("tokens in the front channel", () => {
    const challenged = {
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      code_challenge_method: "S256",
    }

    const implicit = { client_id: "front", response_type: "id_token token", nonce: "n" }

    it.effect("arrive in the fragment with their hashes", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, implicit)
        const fields = new URLSearchParams(reply.location.hash.slice(1))

        assert.strictEqual(fields.get("token_type"), "Bearer")
        assert.strictEqual(fields.get("expires_in"), "3600")
        assert.isNotNull(fields.get("access_token"))
        assert.isNotNull(fields.get("id_token"))
      }),
    )

    it.effect("carry scope claims only when the ID token comes alone", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, {
          ...implicit,
          response_type: "id_token",
          scope: "openid email",
        })
        const fields = new URLSearchParams(reply.location.hash.slice(1))
        const payload = atob((fields.get("id_token") ?? "").split(".")[1] ?? "")

        assert.include(payload, "ada@example.com")
        assert.isNull(fields.get("access_token"))
      }),
    )

    it.effect("come with a code that can be exchanged", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, {
          ...implicit,
          response_type: "token code id_token",
          ...challenged,
        })
        const fields = new URLSearchParams(reply.location.hash.slice(1))
        const payload = atob((fields.get("id_token") ?? "").split(".")[1] ?? "")

        assert.include(payload, "c_hash")
        assert.include(payload, "at_hash")
        assert.isNotNull(fields.get("code"))
      }),
    )

    it.effect("need a nonce, and never travel in a query", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const nonce = yield* ada.get(authorizeUrl({ ...implicit, nonce: undefined }))
        const query = yield* ada.get(authorizeUrl({ ...implicit, response_mode: "query" }))

        assert.include(nonce.location.hash, "error=invalid_request")
        assert.include(query.location.search, "error=invalid_request")
      }),
    )

    it.effect("are not a token request", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.post("/token", { grant_type: "implicit", client_id: "front" }, {})

        assert.include(reply.json, { error: "unauthorized_client" })
      }),
    )

    it.effect("need the client to be allowed", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* TestClock.adjust("1 second")
        const reply = yield* ada.get(authorizeUrl({ ...implicit, client_id: "web" }))

        assert.include(reply.location.hash, "error=unauthorized_client")
      }),
    )
  })
})
