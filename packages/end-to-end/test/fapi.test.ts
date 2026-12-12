import { ClientAssertion } from "@effect-oidc/provider/client-assertion/ClientAssertion"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/provider/client-documents/ClientKeys"
import type { ClaimSet } from "@effect-oidc/provider/account/Claims"
import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import * as CoreProvider from "@effect-oidc/provider/Provider"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { KeyBoundTokens } from "@effect-oidc/provider/key-bound-tokens/KeyBoundTokens"
import * as SecurityProfile from "@effect-oidc/provider/security-profile/SecurityProfile"
import { AuthorizationCodeGrant } from "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant"
import { RefreshTokenGrant } from "@effect-oidc/provider/refresh-token/RefreshTokenGrant"
import { SignedResponses } from "@effect-oidc/provider/signed-responses/SignedResponses"
import { PushedRequests } from "@effect-oidc/provider/pushed-requests/PushedRequests"
import { SignedRequests } from "@effect-oidc/provider/signed-requests/SignedRequests"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it as plain, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Record, Redacted, Schema } from "effect"
import { Jwk, Jwt } from "effect/jose"
import { TestClock } from "effect/testing"
import { Site, layer as plainSite, visitor, type Reply, type Visitor } from "../support/Browser.ts"
import { codeIn, interactionOf, tokensIn } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"
import * as Receiver from "@effect-oidc/provider/testing/Receiver"
import { asserted, signed } from "../support/Registered.ts"

const { issuer, secret, webClient } = Provider

const verifier = "a".repeat(43)

const challenge = "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA"

class Keys extends Context.Service<
  Keys,
  {
    readonly es: Jwk.PrivateKey
    readonly rs: Jwk.PrivateKey
    readonly jwk: Schema.Json
    readonly weak: Schema.Json
    readonly jwks: Schema.Json
  }
>()("@effect-oidc/end-to-end/FapiKeys") {
  static readonly layer = Layer.effect(
    Keys,
    Effect.gen(function* () {
      const es = yield* Jwk.generateKeyPair({ algorithm: "ES256", kid: "es" })
      const rs = yield* Jwk.generateKeyPair({ algorithm: "RS256", kid: "rs" })
      const encode = Schema.encodeEffect(Schema.toCodecJson(Jwk.PublicJwk))
      const jwk = yield* encode(es.publicKey)
      const weak = yield* encode(rs.publicKey)

      return Keys.of({
        es: yield* Jwk.importPrivate(es.privateKey, "ES256"),
        rs: yield* Jwk.importPrivate(rs.privateKey, "RS256"),
        jwk,
        weak,
        jwks: { keys: [jwk, weak] },
      })
    }),
  )
}

const bankWith = (profile: string, jwks: Schema.Json): Partial<Provider.ClientFields> => ({
  authentication: Authentication.cases.Confidential.make({
    method: "private_key_jwt",
    secrets: [],
  }),
  redirectUris: [RedirectUri.make(Provider.callback)],
  grantTypes: ["authorization_code", "refresh_token", "implicit"],
  responseTypes: ["code", "id_token"],
  metadata: { security_profile: profile, jwks },
})

const bankFor = (jwks: Schema.Json) => {
  const registered = Layer.unwrap(
    Effect.gen(function* () {
      return ClientRegistry.layerStatic([
        yield* webClient("bank", secret, bankWith("fapi2", jwks)),
        yield* webClient("vault", secret, bankWith("fapi2-message-signing", jwks)),
        yield* webClient("secretive", secret, { metadata: { security_profile: "fapi2" } }),
        yield* webClient("web", secret),
      ])
    }),
  ).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

  return SecurityProfile.layer.pipe(Layer.provide(registered))
}

const Foundation = Layer.unwrap(
  Effect.map(Keys, ({ jwks }) =>
    Provider.Foundation({ registry: bankFor(jwks), algorithms: ["PS256", "ES256"] }),
  ),
).pipe(Layer.provideMerge(Keys.layer), Layer.provide(BunCrypto.layer))

const features = Layer.mergeAll(
  AuthorizationCodeGrant.layer,
  RefreshTokenGrant.layer,
  PushedRequests.layer(),
  SignedResponses.layer,
  KeyBoundTokens.layer({ algorithms: SecurityProfile.algorithms }),
  ClientAssertion.layer({ algorithms: SecurityProfile.algorithms, audience: "IssuerOnly" }),
  SignedRequests.layer({
    outside: "Ignored",
    algorithms: SecurityProfile.algorithms,
    longest: SecurityProfile.longestRequest,
  }),
).pipe(
  Layer.provide(ClientKeys.layer),
  Layer.provide(ClientDocuments.layer),
  Layer.provideMerge(Receiver.layer),
  Layer.provideMerge(CoreProvider.layer),
  Layer.provideMerge(Foundation),
)

const now = Effect.map(DateTime.now, (at) => DateTime.toEpochMillis(at) / 1000)

const assertion = Effect.fnUntraced(function* (
  client: string,
  changes: ClaimSet = {},
  algorithm: "es" | "rs" = "es",
) {
  const keys = yield* Keys
  const secrets = yield* Secrets
  const at = yield* now
  const token = yield* signed(keys[algorithm], {
    iss: client,
    sub: client,
    aud: issuer,
    exp: at + 60,
    jti: yield* secrets.mint((text) => text),
    ...changes,
  })

  return asserted(token)
})

const proof = Effect.fnUntraced(function* (path: string, strength: "strong" | "weak" = "strong") {
  const keys = yield* Keys
  const key = strength === "strong" ? keys.es : keys.rs
  const jwk = strength === "strong" ? keys.jwk : keys.weak
  const secrets = yield* Secrets
  const claims = {
    jti: yield* secrets.mint((text) => text),
    htm: "POST",
    htu: `${issuer}${path}`,
    iat: yield* now,
  }
  const token = yield* Jwt.sign(Schema.JsonObject, claims, key, { typ: "dpop+jwt", jwk })

  return { dpop: Redacted.value(token) }
})

const request = {
  response_type: "code",
  redirect_uri: Provider.callback,
  scope: "openid offline_access",
  prompt: "consent",
  code_challenge: challenge,
  code_challenge_method: "S256",
}

const push = Effect.fnUntraced(function* (
  by: Visitor,
  client: string,
  form: Readonly<Record<string, string>>,
) {
  const credentials = yield* assertion(client)

  return yield* by.post("/par", { ...form, ...credentials }, {})
})

const decodePushed = Schema.decodeUnknownEffect(Schema.Struct({ request_uri: Schema.String }))

const open = (by: Visitor, client_id: string, request_uri: string) =>
  by.get(`/authorize?${new URLSearchParams({ client_id, request_uri }).toString()}`)

const allowed = Effect.fnUntraced(function* (by: Visitor, client: string, pushed: Reply) {
  const { request_uri } = yield* decodePushed(pushed.json)
  const asked = yield* open(by, client, request_uri)
  const signedIn = yield* by.post(`${interactionOf(asked)}/sign-in`, {
    username: "ada",
    password: "right",
  })

  return yield* by.send(`${interactionOf(signedIn)}/consent`, {
    method: "POST",
    body: new URLSearchParams([
      ["scope", "openid"],
      ["scope", "offline_access"],
    ]),
  })
})

const ask = Effect.fnUntraced(function* (
  by: Visitor,
  client: string,
  form: Readonly<Record<string, string>>,
) {
  const credentials = yield* assertion(client)
  const headers = yield* proof("/token")

  return yield* by.post("/token", { ...form, ...credentials }, headers)
})

const errorIn = (reply: Reply) => reply.location.searchParams.get("error")

layer(Site.layerBare.pipe(Layer.provideMerge(features)))("a FAPI 2.0 app", (it) => {
  it.effect("signs a person in, and keeps its refresh token", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const pushed = yield* push(ada, "bank", request)
      const reply = yield* allowed(ada, "bank", pushed)
      const answered = yield* ask(ada, "bank", {
        grant_type: "authorization_code",
        code: codeIn(reply),
        redirect_uri: Provider.callback,
        code_verifier: verifier,
      })
      const { id_token = "", refresh_token = "" } = yield* tokensIn(answered.json)
      const { protectedHeader } = yield* Jwt.decodeUnverified(id_token)
      const renew = ask(ada, "bank", { grant_type: "refresh_token", refresh_token })
      const first = yield* renew
      const second = yield* renew

      assert.include(answered.json, { token_type: "DPoP" })
      assert.strictEqual(protectedHeader.alg, "PS256")
      assert.notProperty(first.json, "refresh_token")
      assert.strictEqual(second.status, 200)
    }),
  )

  it.effect("stops working when its refresh token runs out", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const pushed = yield* push(ada, "bank", request)
      const reply = yield* allowed(ada, "bank", pushed)
      const answered = yield* ask(ada, "bank", {
        grant_type: "authorization_code",
        code: codeIn(reply),
        redirect_uri: Provider.callback,
        code_verifier: verifier,
      })
      const { refresh_token = "" } = yield* tokensIn(answered.json)
      yield* TestClock.adjust("15 days")
      const late = yield* ask(ada, "bank", { grant_type: "refresh_token", refresh_token })

      assert.include(late.json, { error: "invalid_grant" })
    }),
  )

  it.effect("must push, with a challenge, for a code and nothing else", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { code_challenge: _c, code_challenge_method: _m, ...bare } = request
      const direct = yield* ada.get(
        `/authorize?${new URLSearchParams({ ...request, client_id: "bank" }).toString()}`,
      )
      const unchallenged = yield* push(ada, "bank", bare)
      const implicit = yield* push(ada, "bank", { ...request, response_type: "id_token" })

      assert.strictEqual(errorIn(direct), "invalid_request")
      assert.include(unchallenged.json, { error: "invalid_request" })
      assert.include(implicit.json, { error: "unsupported_response_type" })
    }),
  )

  it.effect("must prove its key with a strong signature", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const credentials = yield* assertion("bank")
      const headers = yield* proof("/par", "weak")
      const pushed = yield* ada.post("/par", { ...request, ...credentials }, headers)

      assert.include(pushed.json, { error: "invalid_dpop_proof" })
    }),
  )

  it.effect("must bind its tokens", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const pushed = yield* push(ada, "bank", request)
      const reply = yield* allowed(ada, "bank", pushed)
      const credentials = yield* assertion("bank")
      const answered = yield* ada.post(
        "/token",
        {
          grant_type: "authorization_code",
          code: codeIn(reply),
          redirect_uri: Provider.callback,
          code_verifier: verifier,
          ...credentials,
        },
        {},
      )

      assert.include(answered.json, { error: "invalid_dpop_proof" })
    }),
  )

  it.effect("proves itself to this provider alone, with a strong signature", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const elsewhere = yield* assertion("bank", { aud: `${issuer}/par` })
      const several = yield* assertion("bank", { aud: [issuer] })
      const weak = yield* assertion("bank", {}, "rs")
      const replies = yield* Effect.forEach([elsewhere, several, weak], (credentials) =>
        ada.post("/par", { ...request, ...credentials }, {}),
      )

      replies.map((reply) => assert.include(reply.json, { error: "invalid_client" }))
    }),
  )

  it.effect("with only a secret is not known here", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* ada.get(
        `/authorize?${new URLSearchParams({ ...request, client_id: "secretive" }).toString()}`,
      )
      const other = yield* ada.get(
        `/authorize?${new URLSearchParams({ ...request, client_id: "web" }).toString()}`,
      )

      assert.strictEqual(asked.status, 400)
      assert.match(interactionOf(other), /^\/interaction\//)
    }),
  )

  describe("that signs its messages", () => {
    const signedRequest = Effect.fnUntraced(function* (
      without: ReadonlyArray<string> = [],
      moved: Readonly<Record<string, number>> = {},
    ) {
      const keys = yield* Keys
      const at = yield* now
      const claims: ClaimSet = {
        iss: "vault",
        client_id: "vault",
        aud: issuer,
        nbf: at + (moved["nbf"] ?? 0),
        exp: at + (moved["exp"] ?? 300),
        ...request,
        response_mode: "jwt",
      }

      return yield* signed(
        keys.es,
        Record.filter(claims, (_, name) => !without.includes(name)),
        "oauth-authz-req+jwt",
      )
    })

    it.effect("gets a signed answer to a signed request", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const object = yield* signedRequest()
        const pushed = yield* push(ada, "vault", { request: object })
        const reply = yield* allowed(ada, "vault", pushed)

        assert.isNotNull(reply.location.searchParams.get("response"))
        assert.isNull(reply.location.searchParams.get("code"))
      }),
    )

    it.effect.each([
      ["no audience", ["aud"], {}],
      ["no start", ["nbf"], {}],
      ["no end", ["exp"], {}],
      ["too long a life", [], { exp: 3601 }],
      ["too old a start", [], { nbf: -3601, exp: -10 }],
      ["an old start", [], { nbf: -3601, exp: 10 }],
      ["a start in the future", [], { nbf: 11 }],
    ] as const)(
      "is refused with %s",
      Effect.fn(function* ([, without, moved]) {
        const ada = yield* visitor
        const object = yield* signedRequest(without, moved)
        const pushed = yield* push(ada, "vault", { request: object })

        assert.include(pushed.json, { error: "invalid_request_object" })
      }),
    )

    it.effect("is refused without one", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const pushed = yield* push(ada, "vault", request)

        assert.include(pushed.json, { error: "invalid_request" })
      }),
    )
  })
})

const Demanding = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStatic([
      yield* webClient("pushes", secret, {
        metadata: { require_pushed_authorization_requests: true },
      }),
      yield* webClient("binds", secret, {
        metadata: { tls_client_certificate_bound_access_tokens: true },
      }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

layer(plainSite({ registry: Demanding }))("a provider without the layers a client needs", (it) => {
  it.effect("refuses the client instead of leaving it unprotected", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const pushes = yield* ada.get(
        `/authorize?${new URLSearchParams({ ...request, client_id: "pushes" }).toString()}`,
      )
      const asked = yield* ada.get(
        `/authorize?${new URLSearchParams({
          client_id: "binds",
          response_type: "code",
          redirect_uri: Provider.callback,
        }).toString()}`,
      )
      const reply = yield* ada.post(`${interactionOf(asked)}/sign-in`, {
        username: "ada",
        password: "right",
      })
      const answered = yield* ada.post(
        "/token",
        {
          grant_type: "authorization_code",
          code: codeIn(reply),
          redirect_uri: Provider.callback,
        },
        { authorization: `Basic ${btoa(`binds:${secret}`)}` },
      )

      assert.strictEqual(pushes.status, 400)
      assert.include(pushes.body, "server_error")
      assert.include(answered.json, { error: "server_error" })
    }),
  )
})

describe("the profile", () => {
  plain.effect("holds a client to https, and lets a certificate bind its tokens", () =>
    Effect.gen(function* () {
      const client = yield* webClient("bank", secret, {
        ...bankWith("fapi2", { keys: [] }),
        authentication: Authentication.cases.Confidential.make({
          method: "tls_client_auth",
          secrets: [],
        }),
        redirectUris: [
          RedirectUri.make(Provider.callback),
          RedirectUri.make("http://127.0.0.1/callback"),
        ],
        idTokenAlgorithm: "ES256",
        metadata: { security_profile: "fapi2", tls_client_certificate_bound_access_tokens: true },
      })
      const secretless = Client.make({
        ...client,
        pkce: "Required",
        authentication: Authentication.cases.Public.make({}),
      })
      const held = yield* Effect.fromOption(SecurityProfile.withProfile(client))

      assert.deepStrictEqual(held.redirectUris, [RedirectUri.make(Provider.callback)])
      assert.deepStrictEqual(held.grantTypes, ["authorization_code", "refresh_token"])
      assert.strictEqual(held.idTokenAlgorithm, "ES256")
      assert.notProperty(held.metadata, "dpop_bound_access_tokens")
      assert.isTrue(Option.isNone(SecurityProfile.withProfile(secretless)))
    }).pipe(Effect.provide(Secrets.layer.pipe(Layer.provide(BunCrypto.layer)))),
  )
})
