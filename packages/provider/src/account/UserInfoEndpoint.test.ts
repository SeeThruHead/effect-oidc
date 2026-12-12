import { BunCrypto } from "@effect/platform-bun"
import { Reply } from "../endpoint/Endpoint.ts"
import { assert, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Schema } from "effect"
import { Jwks, Jws } from "effect/jose"
import * as Endpoint from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { Grants, type NewGrant } from "../grant/Grants.ts"
import { AccountId, ClientId } from "../identifier/Ids.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { ada, callWith, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { ConfirmationKinds, Confirmations } from "../token/Confirmations.ts"
import { TokenSigner } from "../token/TokenSigner.ts"
import type { ClaimSet } from "./Claims.ts"
import { UserInfoEndpoint } from "./UserInfoEndpoint.ts"

const signing = clientWith({
  id: ClientId.make("signing"),
  metadata: { userinfo_signed_response_alg: "ES256" },
})

const unable = clientWith({
  id: ClientId.make("unable"),
  metadata: { userinfo_signed_response_alg: "RS512" },
})

const ByKey = Layer.effectDiscard(
  Features.add([
    ConfirmationKinds.entry("key", {
      scheme: "DPoP",
      confirms: (value, { call }) => Effect.succeed(call.proofs["key"] === value),
    }),
  ]),
)

const Live = UserInfoEndpoint.layer.pipe(
  Layer.provideMerge(Layer.mergeAll(Grants.layer, Confirmations.layer, TokenSigner.layer, ByKey)),
  Layer.provideMerge(Foundation.layer({ clients: [clientWith(), signing, unable] })),
  Layer.provideMerge(BunCrypto.layer),
)

const tokenFor = Effect.fnUntraced(function* (
  scopes: string,
  changes: Partial<NewGrant> = {},
  claims: ClaimSet = {},
) {
  const grants = yield* Grants
  const grant = yield* grants.open({
    client: ClientId.make("web"),
    signIn: { account: ada.id, at: yield* DateTime.now },
    scopes: scopesNamed(scopes),
    ...changes,
  })

  return yield* grants.issueAccessToken(grant, scopesNamed(scopes), { claims })
})

const asked = (call: Endpoint.Call) => Installed.replyOf("userinfo", call)

const bearing = (
  token: string,
  scheme = "Bearer",
  proofs: Endpoint.Call["proofs"] = {},
): Endpoint.Call => callWith({}, { method: "GET", authorization: `${scheme} ${token}`, proofs })

const bodyOf = Effect.fnUntraced(function* (call: Endpoint.Call) {
  const reply = yield* asked(call)

  return Reply.guards.Document(reply) ? reply.body : reply
})

const invalid = { code: "invalid_token", standing: "Unauthorized" } as const

const decodeClaims = Schema.decodeEffect(Schema.fromJsonString(Schema.JsonObject))

layer(Live)("user info", (it) => {
  it.effect("is what the scopes and the request for claims name", () =>
    Effect.gen(function* () {
      const plain = yield* tokenFor("openid")
      const email = yield* tokenFor("openid email")
      const named = yield* tokenFor("openid", { claims: { userinfo: { name: null } } })
      const bodies = yield* Effect.forEach([plain, email, named], (token) => bodyOf(bearing(token)))

      assert.deepStrictEqual(bodies, [
        { sub: "ada" },
        { sub: "ada", email: "ada@example.com", email_verified: true },
        { sub: "ada", name: "Ada Lovelace" },
      ])
    }),
  )

  it.effect("is given for a token in the header or the body of a post, in one place", () =>
    Effect.gen(function* () {
      const token = yield* tokenFor("openid")
      const posted = yield* asked(callWith({ access_token: token }))
      const inQuery = yield* asked(callWith({ access_token: token }, { method: "GET" }))
      const twice = yield* asked(
        callWith({ access_token: token }, { authorization: `Bearer ${token}` }),
      )
      const repeated = yield* asked(
        callWith(
          {},
          {
            parameters: [
              ["access_token", token],
              ["access_token", token],
            ],
          },
        ),
      )

      assert.strictEqual(posted._tag, "Document")
      assert.strictEqual(inQuery._tag, "Failed")
      assert.deepInclude(inQuery, { code: "", standing: "Unauthorized" })
      assert.strictEqual(twice._tag, "Failed")
      assert.deepInclude(twice, { code: "invalid_request" })
      assert.strictEqual(repeated._tag, "Failed")
      assert.deepInclude(repeated, { code: "invalid_request" })
    }),
  )

  it.effect("is not given without a token, and the challenge is in the scheme that was used", () =>
    Effect.gen(function* () {
      const none = yield* asked(callWith({}, { method: "GET" }))
      const basic = yield* asked(callWith({}, { authorization: "Basic eDp5" }))
      const dpop = yield* asked(bearing("x", "DPoP"))
      const token = yield* tokenFor("openid")
      const odd = yield* Effect.all([
        asked(callWith({}, { authorization: `x Bearer ${token}` })),
        asked(callWith({}, { authorization: `Bearer ${token} x` })),
      ])
      odd.map((reply) => assert.deepInclude(reply, { code: "" }))

      assert.deepInclude(none, { code: "", scheme: "Bearer" })
      assert.deepInclude(basic, { code: "", scheme: "Bearer" })
      assert.deepInclude(dpop, { ...invalid, scheme: "DPoP" })
    }),
  )

  it.effect.each(["x", "a".repeat(43)])(
    "is not given for the token %s",
    Effect.fn(function* (token) {
      const reply = yield* asked(bearing(token))

      assert.deepInclude(reply, invalid)
    }),
  )

  it.effect("needs the openid scope, and a person", () =>
    Effect.gen(function* () {
      const email = yield* tokenFor("email")
      const machine = yield* tokenForMachine
      const narrow = yield* asked(bearing(email))
      const nobody = yield* asked(bearing(machine))

      assert.deepInclude(narrow, { code: "insufficient_scope", standing: "Forbidden" })
      assert.deepInclude(nobody, invalid)
    }),
  )

  it.effect("is not given for a person or an app that is gone", () =>
    Effect.gen(function* () {
      const bob = yield* tokenFor("openid", {
        signIn: { account: AccountId.make("bob"), at: yield* DateTime.now },
      })
      const gone = yield* tokenFor("openid", { client: ClientId.make("gone") })

      assert.deepInclude(yield* asked(bearing(bob)), invalid)
      assert.deepInclude(yield* asked(bearing(gone)), invalid)
    }),
  )

  it.effect("is given only for a token that is for the provider", () =>
    Effect.gen(function* () {
      const audiences = [issuer, [issuer, "https://api.example"], "https://api.example", []]
      const replies = yield* Effect.forEach(audiences, (aud) =>
        Effect.flatMap(tokenFor("openid", {}, { aud }), (token) => asked(bearing(token))),
      )

      assert.deepStrictEqual(
        replies.map(({ _tag }) => _tag),
        ["Document", "Document", "Failed", "Failed"],
      )
    }),
  )

  it.effect("needs the proof a token is bound to, in its scheme", () =>
    Effect.gen(function* () {
      const token = yield* tokenFor("openid", {}, { cnf: { key: "k" } })
      const replies = yield* Effect.all([
        asked(bearing(token, "DPoP", { key: "k" })),
        asked(bearing(token, "dpop", { key: "k" })),
        asked(bearing(token, "DPoP", { key: "other" })),
        asked(bearing(token, "Bearer", { key: "k" })),
      ])

      assert.deepStrictEqual(
        replies.map(({ _tag }) => _tag),
        ["Document", "Document", "Failed", "Failed"],
      )
    }),
  )

  it.effect("is signed for an app that asks for that", () =>
    Effect.gen(function* () {
      const keys = yield* KeyStore
      const token = yield* tokenFor("openid email", { client: signing.id })
      const reply = yield* asked(bearing(token))
      const jwt = Reply.guards.Signed(reply) ? reply.token : ""
      const { payload, protectedHeader } = yield* Jws.verifyWithKeySet(jwt, {
        algorithms: ["ES256"],
      }).pipe(Effect.provideService(Jwks.Jwks, Jwks.Jwks.of({ resolve: keys.resolve })))
      const claims = yield* decodeClaims(new TextDecoder().decode(payload))

      assert.strictEqual(protectedHeader.typ, "JWT")
      assert.deepStrictEqual(claims, {
        sub: "ada",
        email: "ada@example.com",
        email_verified: true,
        iss: issuer,
        aud: "signing",
      })
    }),
  )

  it.effect("is unavailable when something behind it is", () =>
    Effect.gen(function* () {
      const token = yield* tokenFor("openid")
      const unsigned = yield* tokenFor("openid", { client: unable.id })
      const replies = yield* Effect.all([
        Failing.during("find access-tokens", asked(bearing(token))),
        Failing.during("accounts", asked(bearing(token))),
        Failing.during("clients", asked(bearing(token))),
        asked(bearing(unsigned)),
      ])

      replies.map((reply) => assert.deepInclude(reply, { code: "server_error" }))
    }),
  )

  it.effect("is announced, with the algorithms it can be signed with", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoint.Endpoints, "userinfo")
      const told = yield* Installed.announced("userinfo")

      assert.deepInclude(endpoint, {
        path: "/userinfo",
        methods: ["GET", "POST"],
        crossOrigin: true,
      })
      assert.deepStrictEqual(told, {
        userinfo_endpoint: `${issuer}/userinfo`,
        userinfo_signing_alg_values_supported: ["ES256"],
      })
    }),
  )
})

const tokenForMachine = Effect.gen(function* () {
  const grants = yield* Grants
  const grant = yield* grants.open({
    client: ClientId.make("web"),
    scopes: scopesNamed("openid"),
  })

  return yield* grants.issueAccessToken(grant, scopesNamed("openid"))
})
