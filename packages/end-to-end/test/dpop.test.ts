import { Authentication } from "@effect-oidc/provider/client/Client"
import type { ClaimSet } from "@effect-oidc/provider/account/Claims"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Confirmations } from "@effect-oidc/provider/token/Confirmations"
import { AccessToken } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { KeyBoundTokens, type Options } from "@effect-oidc/provider/key-bound-tokens/KeyBoundTokens"
import { JwtAccessToken } from "@effect-oidc/provider/jwt-access-token/JwtAccessToken"
import { PushedRequests } from "@effect-oidc/provider/pushed-requests/PushedRequests"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Redacted, Schema } from "effect"
import { Jwk, Jwt } from "effect/jose"
import { TestClock } from "effect/testing"
import { Site, visitor, type Reply, type Visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  basic,
  bearer,
  claimsOf,
  codeIn,
  consented,
  exchange,
  interactionOf,
  signIn,
  tokensIn,
  web,
} from "../support/Flow.ts"
import * as Failing from "@effect-oidc/provider/testing/Failing"
import * as Provider from "../support/Provider.ts"

const { during } = Failing

const { issuer, secret, webClient } = Provider

const verifier = "a".repeat(43)

const challenge = "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA"

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStatic([
      yield* webClient("web", secret),
      yield* webClient("bound", secret, { metadata: { dpop_bound_access_tokens: true } }),
      yield* webClient("readable", secret, { metadata: { access_token_format: "jwt" } }),
      yield* webClient("public", secret, {
        authentication: Authentication.cases.Public.make({}),
        pkce: "Required",
        consent: "Implicit",
      }),
      yield* webClient("front", secret, {
        authentication: Authentication.cases.Public.make({}),
        pkce: "Required",
        grantTypes: ["implicit"],
        responseTypes: ["id_token token"],
        metadata: { dpop_bound_access_tokens: true },
      }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const siteWith = (options?: Options) =>
  Layer.unwrap(
    Effect.map(Failing.Faults, (faults) =>
      Site.layer.pipe(
        Layer.provideMerge(
          Layer.mergeAll(
            KeyBoundTokens.layer(options),
            PushedRequests.layer(),
            JwtAccessToken.layer(),
          ).pipe(
            Layer.provideMerge(
              Provider.layer({
                registry: Clients,
                records: Failing.records.pipe(Layer.provide(Layer.succeed(Failing.Faults, faults))),
              }),
            ),
          ),
        ),
      ),
    ),
  ).pipe(Layer.provideMerge(Failing.Faults.layer))

const makeKey = Effect.fnUntraced(function* (algorithm: Jwk.AsymmetricAlgorithm = "ES256") {
  const pair = yield* Jwk.generateKeyPair({ algorithm })
  const signing = yield* Jwk.importPrivate(pair.privateKey, algorithm)
  const jwk = yield* Schema.encodeEffect(Schema.toCodecJson(Jwk.PublicJwk))(pair.publicKey).pipe(
    Effect.flatMap(Schema.decodeUnknownEffect(Schema.JsonObject)),
  )
  const jkt = yield* Jwk.thumbprint(pair.publicKey)

  return { signing, jwk, jkt }
})
type Key = Effect.Success<ReturnType<typeof makeKey>>

const proofBy = Effect.fnUntraced(function* (
  key: Key,
  changes: ClaimSet = {},
  header: Readonly<Record<string, Schema.Json>> = {},
) {
  const secrets = yield* Secrets
  const now = yield* DateTime.now
  const claims = {
    jti: yield* secrets.mint((text) => text),
    htm: "POST",
    htu: `${issuer}/token`,
    iat: DateTime.toEpochMillis(now) / 1000,
    ...changes,
  }
  const token = yield* Jwt.sign(Schema.JsonObject, claims, key.signing, {
    typ: "dpop+jwt",
    jwk: key.jwk,
    ...header,
  })

  return Redacted.value(token)
})

const withProof = (proof: string, headers: Record<string, string> = web) => ({
  ...headers,
  dpop: proof,
})

const tokensFor = Effect.fnUntraced(function* (by: Visitor, key: Key, client = "web") {
  const reply = yield* signIn(by, { client_id: client })
  const proof = yield* proofBy(key)

  return yield* exchange(by, codeIn(reply), {}, withProof(proof, basic(client, secret)))
})

const decodeTyped = Schema.decodeUnknownEffect(
  Schema.Struct({ access_token: Schema.String, token_type: Schema.String }),
)

const askInfo = Effect.fnUntraced(function* (
  by: Visitor,
  token: string,
  key: Key,
  changes: ClaimSet = {},
) {
  const secrets = yield* Secrets
  const ath = yield* secrets.hash(token)
  const proof = yield* proofBy(key, { htm: "GET", htu: `${issuer}/userinfo`, ath, ...changes })

  return yield* by.get("/userinfo", { authorization: `DPoP ${token}`, dpop: proof })
})

const errorIn = (reply: Reply) => reply.location.searchParams.get("error")

const invalid = { error: "invalid_dpop_proof" }

layer(siteWith())("DPoP", (it) => {
  it.effect("binds an access token to the key, and says so everywhere", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      const answered = yield* tokensFor(ada, key)
      const { access_token, token_type } = yield* decodeTyped(answered.json)
      const info = yield* askInfo(ada, access_token, key)
      const described = yield* ada.post("/introspect", { token: access_token }, web)
      const discovery = yield* ada.get("/.well-known/openid-configuration")

      assert.strictEqual(token_type, "DPoP")
      assert.include(info.json, { sub: "ada" })
      assert.deepInclude(described.json, { token_type: "DPoP", cnf: { jkt: key.jkt } })
      assert.property(discovery.json, "dpop_signing_alg_values_supported")
    }),
  )

  it.effect.each(["EdDSA", "PS256", "ES384"] as const)(
    "takes a proof by %s",
    Effect.fn(function* (algorithm) {
      const ada = yield* visitor
      const key = yield* makeKey(algorithm)
      const answered = yield* tokensFor(ada, key)

      assert.strictEqual(answered.status, 200)
    }),
  )

  it.effect("is in a token an API reads itself", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      const answered = yield* tokensFor(ada, key, "readable")
      const { access_token } = yield* tokensIn(answered.json)
      const claims = yield* claimsOf(access_token)

      assert.deepStrictEqual(claims["cnf"], { jkt: key.jkt })
    }),
  )

  describe("a proof", () => {
    it.effect.each([
      ["for another method", { htm: "GET" }, {}],
      ["for another address", { htu: `${issuer}/other` }, {}],
      ["for no address", { htu: "token" }, {}],
      ["without an id", { jti: "" }, {}],
      ["that is too old", { iat: -61 }, {}],
      ["from the future", { iat: 11 }, {}],
      ["of another type", {}, { typ: "JWT" }],
      ["with no key", {}, { jwk: null }],
    ] as const)(
      "%s is refused, and the code lives on",
      Effect.fn(function* ([, changes, header]) {
        const ada = yield* visitor
        const key = yield* makeKey()
        const reply = yield* signIn(ada)
        const proof = yield* proofBy(key, changes, header)
        const refused = yield* exchange(ada, codeIn(reply), {}, withProof(proof))
        const good = yield* proofBy(key, { htu: `${issuer}/token?a=1#b`, iat: -59 })
        const answered = yield* exchange(ada, codeIn(reply), {}, withProof(good))

        assert.include(refused.json, invalid)
        assert.strictEqual(answered.status, 200)
      }),
    )

    it.effect("by another key than the one it names, or that is no JWT, is refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const other = yield* makeKey()
        const reply = yield* signIn(ada)
        const forged = yield* proofBy({ ...key, jwk: other.jwk })
        const refused = yield* exchange(ada, codeIn(reply), {}, withProof(forged))
        const garbage = yield* exchange(ada, codeIn(reply), {}, withProof("x"))

        assert.include(refused.json, invalid)
        assert.include(garbage.json, invalid)
      }),
    )

    it.effect("that gives its private key away is refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const reply = yield* signIn(ada)
        const proof = yield* proofBy(key, {}, { jwk: { ...key.jwk, d: "a" } })
        const refused = yield* exchange(ada, codeIn(reply), {}, withProof(proof))

        assert.include(refused.json, invalid)
      }),
    )

    it.effect("is used once", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const proof = yield* proofBy(key)
        const first = yield* signIn(ada)
        const second = yield* signIn(ada)
        const answered = yield* exchange(ada, codeIn(first), {}, withProof(proof))
        const replayed = yield* exchange(ada, codeIn(second), {}, withProof(proof))

        assert.strictEqual(answered.status, 200)
        assert.include(replayed.json, invalid)
      }),
    )

    it.effect("that cannot be remembered is a server error", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const reply = yield* during("insert dpop-proofs", tokensFor(ada, key))

        assert.include(reply.json, { error: "server_error" })
      }),
    )
  })

  describe("a bound token", () => {
    it.effect("is refused as a bearer token, and a bearer token as a bound one", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const answered = yield* tokensFor(ada, key)
        const { access_token } = yield* tokensIn(answered.json)
        const plain = yield* signIn(ada)
        const unbound = yield* exchange(ada, codeIn(plain))
        const free = yield* tokensIn(unbound.json)
        const asBearer = yield* ada.get("/userinfo", bearer(access_token))
        const asBound = yield* askInfo(ada, free.access_token, key)

        assert.strictEqual(asBearer.status, 401)
        assert.strictEqual(asBound.status, 401)
        assert.match(asBound.headers.get("www-authenticate") ?? "", /^DPoP error="invalid_token"/)
      }),
    )

    it.effect.each([
      ["no proof of this token", { ath: "a" }],
      ["a proof for another method", { htm: "POST" }],
      ["a proof for another address", { htu: `${issuer}/token` }],
    ] as const)(
      "with %s is refused",
      Effect.fn(function* ([, changes]) {
        const ada = yield* visitor
        const key = yield* makeKey()
        const answered = yield* tokensFor(ada, key)
        const { access_token } = yield* tokensIn(answered.json)
        const info = yield* askInfo(ada, access_token, key, changes)

        assert.strictEqual(info.status, 401)
      }),
    )

    it.effect("with no proof, or one by another key, is refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const other = yield* makeKey()
        const answered = yield* tokensFor(ada, key)
        const { access_token } = yield* tokensIn(answered.json)
        const bare = yield* ada.get("/userinfo", { authorization: `DPoP ${access_token}` })
        const stolen = yield* askInfo(ada, access_token, other)

        assert.strictEqual(bare.status, 401)
        assert.strictEqual(stolen.status, 401)
      }),
    )

    it.effect("in a way nobody here knows is refused", () =>
      Effect.gen(function* () {
        const confirmations = yield* Confirmations
        const isAllowed = yield* confirmations.allow(
          { cnf: { magic: "a" } },
          {
            call: { method: "GET", parameters: [], proofs: {} },
            scheme: "Bearer",
            token: AccessToken.make("a".repeat(43)),
            url: issuer,
          },
        )

        assert.isFalse(isAllowed)
      }),
    )
  })

  describe("a refresh token", () => {
    it.effect("of a public app is bound to the key", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const other = yield* makeKey()
        const asked = yield* signIn(ada, {
          client_id: "public",
          scope: "openid offline_access",
          prompt: "consent",
          code_challenge: challenge,
          code_challenge_method: "S256",
        })
        const reply = yield* ada.send(`${interactionOf(asked)}/consent`, {
          method: "POST",
          body: new URLSearchParams([
            ["scope", "openid"],
            ["scope", "offline_access"],
          ]),
        })
        const proof = yield* proofBy(key)
        const answered = yield* exchange(
          ada,
          codeIn(reply),
          { client_id: "public", code_verifier: verifier },
          { dpop: proof },
        )
        const { refresh_token = "" } = yield* tokensIn(answered.json)
        const renew = Effect.fnUntraced(function* (by: Key | undefined) {
          const headers = by === undefined ? {} : { dpop: yield* proofBy(by) }

          return yield* ada.post(
            "/token",
            { grant_type: "refresh_token", refresh_token, client_id: "public" },
            headers,
          )
        })
        const none = yield* renew(undefined)
        const stolen = yield* renew(other)
        const renewed = yield* renew(key)

        assert.include(none.json, { error: "invalid_grant" })
        assert.include(stolen.json, { error: "invalid_grant" })
        assert.strictEqual(renewed.status, 200)
      }),
    )

    it.effect("of an app with a secret is not", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const { refresh_token = "" } = yield* consented(ada)
        const proof = yield* proofBy(key)
        const renewed = yield* ada.post(
          "/token",
          { grant_type: "refresh_token", refresh_token },
          withProof(proof),
        )
        const { token_type } = yield* decodeTyped(renewed.json)

        assert.strictEqual(token_type, "DPoP")
      }),
    )
  })

  describe("an app that only wants bound tokens", () => {
    it.effect("is refused without a proof", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const reply = yield* signIn(ada, { client_id: "bound" })
        const bare = yield* exchange(ada, codeIn(reply), {}, basic("bound", secret))
        const answered = yield* tokensFor(ada, key, "bound")

        assert.include(bare.json, invalid)
        assert.strictEqual(answered.status, 200)
      }),
    )

    it.effect("gets none in the front channel", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, {
          client_id: "front",
          response_type: "id_token token",
          nonce: "n",
        })

        assert.include(reply.location.hash, "error=invalid_dpop_proof")
      }),
    )
  })

  describe("a code", () => {
    it.effect("asked for with a key is only for that key", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const other = yield* makeKey()
        const reply = yield* signIn(ada, { dpop_jkt: key.jkt })
        const none = yield* exchange(ada, codeIn(reply))
        const theirs = yield* proofBy(other)
        const stolen = yield* exchange(ada, codeIn(reply), {}, withProof(theirs))
        const ours = yield* proofBy(key)
        const answered = yield* exchange(ada, codeIn(reply), {}, withProof(ours))
        const muddled = yield* ada.get(authorizeUrl({ dpop_jkt: "short" }))

        assert.include(none.json, invalid)
        assert.include(stolen.json, invalid)
        assert.strictEqual(answered.status, 200)
        assert.strictEqual(errorIn(muddled), "invalid_request")
      }),
    )

    it.effect("whose request was pushed with a proof is only for that key", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const key = yield* makeKey()
        const other = yield* makeKey()
        const request = { response_type: "code", redirect_uri: Provider.callback, scope: "openid" }
        const url = { htu: `${issuer}/par` }
        const good = yield* proofBy(key, url)
        const again = yield* proofBy(key, url)
        const unproven = yield* ada.post("/par", request, web)
        const pushed = yield* ada.post("/par", request, withProof(good))
        const disagreeing = yield* ada.post(
          "/par",
          { ...request, dpop_jkt: other.jkt },
          withProof(again),
        )
        const { request_uri } = yield* Schema.decodeUnknownEffect(
          Schema.Struct({ request_uri: Schema.String }),
        )(pushed.json)
        const asked = yield* ada.get(
          `/authorize?${new URLSearchParams({ client_id: "web", request_uri }).toString()}`,
        )
        const reply = yield* ada.post(`${interactionOf(asked)}/sign-in`, {
          username: "ada",
          password: "right",
        })
        const theirs = yield* proofBy(other)
        const stolen = yield* exchange(ada, codeIn(reply), {}, withProof(theirs))
        const ours = yield* proofBy(key)
        const answered = yield* exchange(ada, codeIn(reply), {}, withProof(ours))

        assert.strictEqual(unproven.status, 201)
        assert.include(disagreeing.json, invalid)
        assert.include(stolen.json, invalid)
        assert.strictEqual(answered.status, 200)
      }),
    )
  })

  it.effect("goes on after the key's earlier proofs are forgotten", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      yield* tokensFor(ada, key)
      yield* TestClock.adjust("10 minutes")
      const answered = yield* tokensFor(ada, key)

      assert.strictEqual(answered.status, 200)
    }),
  )
})

const nonceIn = ({ headers }: Reply) => headers.get("dpop-nonce") ?? ""

const proofFor = Effect.fnUntraced(function* (key: Key, nonce: string) {
  const proof = yield* proofBy(key, { nonce })

  return withProof(proof)
})

const freshNonce = Effect.fnUntraced(function* (by: Visitor, key: Key) {
  const request = { response_type: "code", redirect_uri: Provider.callback, scope: "openid" }
  const proof = yield* proofBy(key, { htu: `${issuer}/par` })

  return nonceIn(yield* by.post("/par", request, withProof(proof)))
})

layer(siteWith({ nonces: true }))("a provider that gives nonces", (it) => {
  it.effect("asks for one, and the code is still good with it", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      const reply = yield* signIn(ada)
      const bare = yield* proofBy(key)
      const refused = yield* exchange(ada, codeIn(reply), {}, withProof(bare))
      const nonce = nonceIn(refused)
      const headers = yield* proofFor(key, nonce)
      const answered = yield* exchange(ada, codeIn(reply), {}, headers)

      assert.strictEqual(refused.status, 400)
      assert.include(refused.json, { error: "use_dpop_nonce" })
      assert.isAtLeast(nonce.length, 40)
      assert.include(refused.headers.get("access-control-expose-headers") ?? "", "dpop-nonce")
      assert.strictEqual(answered.status, 200)
      assert.isNull(answered.headers.get("dpop-nonce"))
    }),
  )

  it.effect("asks where a token is used too, as that place does", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      const nonce = yield* freshNonce(ada, key)
      const reply = yield* signIn(ada)
      const headers = yield* proofFor(key, nonce)
      const answered = yield* exchange(ada, codeIn(reply), {}, headers)
      const { access_token } = yield* tokensIn(answered.json)
      const refused = yield* askInfo(ada, access_token, key)
      const info = yield* askInfo(ada, access_token, key, { nonce: nonceIn(refused) })

      assert.strictEqual(refused.status, 401)
      assert.match(refused.headers.get("www-authenticate") ?? "", /^DPoP error="use_dpop_nonce"/)
      assert.strictEqual(info.status, 200)
    }),
  )

  it.effect("takes the last one for a while, then no longer", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      const nonce = yield* freshNonce(ada, key)
      yield* TestClock.adjust("5 minutes")
      const reply = yield* signIn(ada)
      const next = yield* freshNonce(ada, key)
      const later = yield* proofFor(key, nonce)
      const answered = yield* exchange(ada, codeIn(reply), {}, later)
      yield* TestClock.adjust("5 minutes")
      const again = yield* signIn(ada)
      const tooLate = yield* proofFor(key, nonce)
      const refused = yield* exchange(ada, codeIn(again), {}, tooLate)

      assert.notStrictEqual(next, nonce)
      assert.strictEqual(answered.status, 200)
      assert.include(refused.json, { error: "use_dpop_nonce" })
    }),
  )

  it.effect("does not take one made up, and does not ask an app that binds nothing", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      const reply = yield* signIn(ada)
      const headers = yield* proofFor(key, "made up")
      const refused = yield* exchange(ada, codeIn(reply), {}, headers)
      const plain = yield* exchange(ada, codeIn(reply))

      assert.include(refused.json, { error: "use_dpop_nonce" })
      assert.strictEqual(plain.status, 200)
    }),
  )

  it.effect("lets a public app renew after asking it for one", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      const nonce = yield* freshNonce(ada, key)
      const asked = yield* signIn(ada, {
        client_id: "public",
        scope: "openid offline_access",
        prompt: "consent",
        code_challenge: challenge,
        code_challenge_method: "S256",
      })
      const reply = yield* ada.send(`${interactionOf(asked)}/consent`, {
        method: "POST",
        body: new URLSearchParams([
          ["scope", "openid"],
          ["scope", "offline_access"],
        ]),
      })
      const first = yield* proofBy(key, { nonce })
      const answered = yield* exchange(
        ada,
        codeIn(reply),
        { client_id: "public", code_verifier: verifier },
        { dpop: first },
      )
      const { refresh_token = "" } = yield* tokensIn(answered.json)
      const form = { grant_type: "refresh_token", refresh_token, client_id: "public" }
      const bare = yield* proofBy(key)
      const refused = yield* ada.post("/token", form, { dpop: bare })
      const fresh = yield* proofBy(key, { nonce: nonceIn(refused) })
      const renewed = yield* ada.post("/token", form, { dpop: fresh })

      assert.include(refused.json, { error: "use_dpop_nonce" })
      assert.strictEqual(renewed.status, 200)
    }),
  )

  it.effect("cannot ask while storage is down", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const key = yield* makeKey()
      const proof = yield* proofBy(key, { htu: `${issuer}/par` })
      const reply = yield* during("find dpop-nonces", ada.post("/par", {}, withProof(proof)))

      assert.include(reply.json, { error: "server_error" })
    }),
  )
})

layer(siteWith({ required: true }))("a provider that only gives bound tokens", (it) => {
  it.effect("refuses any app without a proof", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* signIn(ada)
      const answered = yield* exchange(ada, codeIn(reply))

      assert.include(answered.json, invalid)
    }),
  )
})
