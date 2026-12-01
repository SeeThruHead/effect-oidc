import { KeyStore } from "@effect-oidc/provider/keys/KeyStore"
import { SignedResponses } from "@effect-oidc/provider/signed-responses/SignedResponses"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Schema } from "effect"
import { Jwk, Jwks, Jwt } from "effect/jose"
import { Site, layer as plainSite, visitor, type Reply } from "../support/Browser.ts"
import { authorizeUrl, exchange, interactionOf, signIn } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"
import { attempt, register } from "../support/Registered.ts"

const site = Site.layer.pipe(
  Layer.provideMerge(SignedResponses.layer.pipe(Layer.provideMerge(Provider.layer()))),
)

const verified = Effect.fnUntraced(function* (
  token: string,
  algorithm: Jwk.AsymmetricAlgorithm = "RS256",
) {
  const { resolve } = yield* KeyStore

  return yield* Jwt.verifyWithKeySet(
    Schema.Struct({
      iss: Schema.String,
      aud: Schema.String,
      exp: Schema.Finite,
      state: Schema.String,
      code: Schema.optionalKey(Schema.String),
      error: Schema.optionalKey(Schema.String),
      id_token: Schema.optionalKey(Schema.String),
    }),
    token,
    { algorithms: [algorithm] },
  ).pipe(
    Effect.map(({ claims }) => ({ payload: claims })),
    Effect.provideService(Jwks.Jwks, Jwks.Jwks.of({ resolve })),
  )
})

const inQuery = (reply: Reply) => Object.fromEntries(reply.location.searchParams)

const inFragment = (reply: Reply) =>
  Object.fromEntries(new URLSearchParams(reply.location.hash.slice(1)))

const implicit = { client_id: "front", response_type: "id_token", nonce: "n" }

layer(site)("a signed authorization response", (it) => {
  it.effect("is one token in the query, good for ten minutes, with the whole answer inside", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* signIn(ada, { response_mode: "jwt" })
      const fields = inQuery(reply)
      const { payload } = yield* verified(fields["response"] ?? "")
      const answered = yield* exchange(ada, payload.code ?? "")

      assert.deepStrictEqual(Object.keys(fields), ["response"])
      assert.include(payload, {
        iss: Provider.issuer,
        aud: "web",
        exp: 600,
        state: "the-state",
      })
      assert.strictEqual(answered.status, 200)
    }),
  )

  it.effect.each(["query.jwt", "fragment.jwt"] as const)(
    "goes where %s says",
    Effect.fn(function* (response_mode) {
      const ada = yield* visitor
      const reply = yield* signIn(ada, { response_mode })
      const fields = response_mode === "query.jwt" ? inQuery(reply) : inFragment(reply)
      const { payload } = yield* verified(fields["response"] ?? "")

      assert.isDefined(payload.code)
    }),
  )

  it.effect("can be posted by the browser", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* signIn(ada, { response_mode: "form_post.jwt" })
      const token = /name="response" value="([^"]+)"/.exec(reply.body)?.[1] ?? ""
      const { payload } = yield* verified(token)

      assert.isDefined(payload.code)
      assert.notInclude(reply.body, `name="code"`)
    }),
  )

  it.effect("goes in the fragment when it carries tokens, and never in a query", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* signIn(ada, { ...implicit, response_mode: "jwt" })
      const { payload } = yield* verified(inFragment(reply)["response"] ?? "")
      const query = yield* ada.get(authorizeUrl({ ...implicit, response_mode: "query.jwt" }))
      const refused = yield* verified(inQuery(query)["response"] ?? "")

      assert.isDefined(payload.id_token)
      assert.strictEqual(refused.payload.error, "invalid_request")
      assert.isUndefined(refused.payload.id_token)
    }),
  )

  it.effect("carries an error the same way", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.get(authorizeUrl({ response_mode: "jwt", prompt: "none" }))
      const { payload } = yield* verified(inQuery(reply)["response"] ?? "")

      assert.include(payload, { error: "login_required", state: "the-state" })
    }),
  )

  it.effect("is signed with the algorithm the client registered", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id } = yield* register(ada, { authorization_signed_response_alg: "ES384" })
      const asked = yield* signIn(ada, { client_id, response_mode: "jwt" })
      const reply = yield* ada.post(`${interactionOf(asked)}/consent`, { scope: "openid" })
      const { payload } = yield* verified(inQuery(reply)["response"] ?? "", "ES384")
      const unsigned = yield* attempt(ada, { authorization_signed_response_alg: "none" })

      assert.strictEqual(payload.aud, client_id)
      assert.include(unsigned.json, { error: "invalid_client_metadata" })
    }),
  )

  it.effect("that cannot be signed is an error here, and nothing is sent to the app", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* signIn(ada, { client_id: "unsigned", response_mode: "jwt" })

      assert.strictEqual(reply.status, 400)
      assert.include(reply.body, "could not be signed")
      assert.isNull(reply.headers.get("location"))
    }),
  )

  it.effect("is in the discovery document", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.get("/.well-known/openid-configuration")

      assert.deepInclude(reply.json, {
        response_modes_supported: [
          "query",
          "fragment",
          "form_post",
          "query.jwt",
          "fragment.jwt",
          "form_post.jwt",
          "jwt",
        ],
        authorization_signing_alg_values_supported: ["RS256", "ES384", "EdDSA"],
      })
    }),
  )
})

layer(plainSite())("a provider without signed responses", (it) => {
  it.effect("does not know the mode", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.get(authorizeUrl({ response_mode: "jwt" }))

      assert.include(inQuery(reply), { error: "invalid_request" })
    }),
  )
})
