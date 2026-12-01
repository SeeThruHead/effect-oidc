import type { ClaimSet } from "@effect-oidc/provider/account/Claims"
import { PushedRequests } from "@effect-oidc/provider/pushed-requests/PushedRequests"
import type * as SignedRequests from "@effect-oidc/provider/signed-requests/SignedRequests"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Schema } from "effect"
import { Site, layer as plainSite, visitor, type Reply, type Visitor } from "../support/Browser.ts"
import { authorizeUrl, basic, interactionOf } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"
import { asserted, assertionFor, keyPair, register, signed } from "../support/Registered.ts"

const TYPE = "oauth-authz-req+jwt"

const siteWith = (requests: SignedRequests.Options) =>
  Site.layer.pipe(
    Layer.provideMerge(
      PushedRequests.layer().pipe(Layer.provideMerge(Provider.layer({ requests }))),
    ),
  )

const registerWithKey = Effect.fnUntraced(function* (ada: Visitor, metadata: ClaimSet = {}) {
  const { jwks, signing } = yield* keyPair("k1")
  const { client_id } = yield* register(ada, {
    token_endpoint_auth_method: "private_key_jwt",
    jwks,
    ...metadata,
  })

  return { client_id, signing }
})

const claims = (client_id: string): ClaimSet => ({
  iss: client_id,
  aud: Provider.issuer,
  exp: 60,
  client_id,
  response_type: "code",
  redirect_uri: Provider.callback,
  scope: "openid",
  state: "signed-state",
})

const errorIn = (reply: Reply) => reply.location.searchParams.get("error")

const declined = (ada: Visitor, asked: Reply) => ada.post(`${interactionOf(asked)}/deny`, {})

const decodePushed = Schema.decodeUnknownEffect(Schema.Struct({ request_uri: Schema.String }))

const visit = (ada: Visitor, parameters: Record<string, string>) =>
  ada.get(`/authorize?${new URLSearchParams(parameters).toString()}`)

layer(siteWith({ outside: "Ignored" }))("a request that is only what was signed", (it) => {
  it.effect("needs nothing beside it but the client", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id, signing } = yield* registerWithKey(ada)
      const request = yield* signed(signing, claims(client_id), "application/OAuth-authz-REQ+jwt")
      const asked = yield* visit(ada, { client_id, request })
      const reply = yield* declined(ada, asked)

      assert.strictEqual(reply.location.searchParams.get("state"), "signed-state")
    }),
  )

  it.effect("takes nothing from outside, not even what the object leaves out", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id, signing } = yield* registerWithKey(ada)
      const { state: _state, ...unstated } = claims(client_id)
      const request = yield* signed(signing, unstated, "JWT")
      const asked = yield* ada.get(
        authorizeUrl({ client_id, request, response_type: "id_token", prompt: "none" }),
      )
      const reply = yield* declined(ada, asked)

      assert.strictEqual(errorIn(reply), "access_denied")
      assert.isNull(reply.location.searchParams.get("state"))
    }),
  )

  it.effect("is refused when it could be a token of another kind, or holds another request", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id, signing } = yield* registerWithKey(ada)
      const base = claims(client_id)
      const { client_id: _id, ...nameless } = base
      const objects = yield* Effect.all([
        signed(signing, base, "at+jwt"),
        signed(signing, { ...base, sub: client_id }, TYPE),
        signed(signing, nameless, TYPE),
        signed(signing, { ...base, request: "a.b.c" }, TYPE),
        signed(signing, { ...base, request_uri: "urn:x" }, TYPE),
        assertionFor(signing, client_id),
      ])
      const replies = yield* Effect.forEach(objects, (request) =>
        ada.get(authorizeUrl({ client_id, request })),
      )

      replies.map((reply) => assert.strictEqual(errorIn(reply), "invalid_request_object"))
    }),
  )

  it.effect("may leave its type out", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id, signing } = yield* registerWithKey(ada)
      const request = yield* signed(signing, claims(client_id))
      const asked = yield* visit(ada, { client_id, request })

      assert.match(interactionOf(asked), /^\/interaction\//)
    }),
  )
})

layer(siteWith({}))("a client that must sign", (it) => {
  it.effect("is refused without an object, and others are not", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id, signing } = yield* registerWithKey(ada, {
        require_signed_request_object: true,
      })
      const request = yield* signed(signing, claims(client_id))
      const plain = yield* ada.get(authorizeUrl({ client_id }))
      const other = yield* ada.get(authorizeUrl())
      const asked = yield* ada.get(authorizeUrl({ client_id, request }))

      assert.strictEqual(errorIn(plain), "invalid_request")
      assert.match(interactionOf(other), /^\/interaction\//)
      assert.match(interactionOf(asked), /^\/interaction\//)
    }),
  )
})

const everything = { outside: "Ignored", required: true } as const

layer(siteWith(everything))("a provider that wants every request signed", (it) => {
  it.effect("refuses a plain push, and takes a signed one from the browser by its address", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id, signing } = yield* registerWithKey(ada)
      const request = yield* signed(signing, claims(client_id))
      const token = yield* assertionFor(signing, client_id)
      const plain = yield* ada.post(
        "/par",
        { response_type: "code", redirect_uri: Provider.callback },
        basic("web", Provider.secret),
      )
      const pushed = yield* ada.post("/par", { request, ...asserted(token) }, {})
      const { request_uri } = yield* decodePushed(pushed.json)
      const asked = yield* visit(ada, { client_id, request_uri })
      const reply = yield* declined(ada, asked)
      const discovery = yield* ada.get("/.well-known/openid-configuration")

      assert.include(plain.json, { error: "invalid_request" })
      assert.strictEqual(reply.location.searchParams.get("state"), "signed-state")
      assert.include(discovery.json, { require_signed_request_object: true })
    }),
  )
})

layer(plainSite())("a provider that wants nothing signed", (it) => {
  it.effect("says so", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const discovery = yield* ada.get("/.well-known/openid-configuration")

      assert.include(discovery.json, { require_signed_request_object: false })
    }),
  )
})
