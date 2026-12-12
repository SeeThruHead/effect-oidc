import { Authentication } from "@effect-oidc/provider/client/Client"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import { ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import { KeyStore } from "@effect-oidc/provider/keys/KeyStore"
import { standardScopes } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { TokenIssuer } from "@effect-oidc/provider/token/TokenIssuer"
import { ClientCredentialsGrant } from "@effect-oidc/provider/client-credentials/ClientCredentialsGrant"
import { JwtAccessToken, type Options } from "@effect-oidc/provider/jwt-access-token/JwtAccessToken"
import { ResourceIndicators } from "@effect-oidc/provider/resource-indicators/ResourceIndicators"
import {
  Resource,
  ResourceId,
  Resources,
  ResourcesUnavailable,
  SharedScope,
} from "@effect-oidc/provider/resource-indicators/Resources"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it as plain, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Ref, Schema } from "effect"
import { Jwks, Jwt } from "effect/jose"
import { Site, visitor, type Reply, type Visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  basic,
  bearer,
  claimsOf,
  codeIn,
  exchange,
  interactionOf,
  refresh,
  signIn,
  tokensIn,
} from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"
import { keyPair, register, signed } from "../support/Registered.ts"

const { secret, webClient } = Provider

const named = (names: string) => names.split(" ").map((name) => Scope.make(name))

const mail = Resource.make({
  id: ResourceId.make("https://mail.example"),
  scopes: [Scope.make("mail:read"), Scope.make("mail:send")],
})

const files = Resource.make({
  id: ResourceId.make("urn:files"),
  scopes: [Scope.make("files")],
})

const photos = Resource.make({
  id: ResourceId.make("https://photos.example/api"),
  scopes: [Scope.make("photos")],
})

class Offered extends Context.Service<Offered, Ref.Ref<ReadonlyArray<Resource>>>()(
  "@effect-oidc/end-to-end/Offered",
) {
  static readonly layer = Layer.effect(
    Offered,
    Ref.make<ReadonlyArray<Resource>>([mail, files, photos]),
  )
}

const ChangingResources = Layer.effect(
  Resources,
  Effect.map(Offered, (offered) =>
    Resources.of({
      all: Effect.filterOrFail(
        Ref.get(offered),
        (all) => all.length > 0,
        () => new ResourcesUnavailable({ cause: "down" }),
      ),
    }),
  ),
)

const everything = named("openid offline_access email mail:read mail:send files")

const jwt = { metadata: { access_token_format: "jwt" } }

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStaticAndRecords([
      yield* webClient("web", secret, { scopes: everything }),
      yield* webClient("reader", secret, { scopes: named("openid mail:read") }),
      yield* webClient("careful", secret, { scopes: everything, consent: "Required" }),
      yield* webClient("worker", secret, {
        grantTypes: ["client_credentials"],
        scopes: everything,
      }),
      yield* webClient("front", secret, {
        authentication: Authentication.cases.Public.make({}),
        pkce: "Required",
        grantTypes: ["implicit"],
        responseTypes: ["id_token token"],
        scopes: everything,
      }),
      yield* webClient("jwt", secret, { scopes: everything, ...jwt }),
      yield* webClient("jwt-worker", secret, {
        grantTypes: ["client_credentials"],
        scopes: everything,
        ...jwt,
      }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const siteWith = (options?: Options) =>
  Site.layer.pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        ResourceIndicators.layer.pipe(Layer.provide(ChangingResources)),
        JwtAccessToken.layer(options),
        ClientCredentialsGrant.layer,
      ).pipe(
        Layer.provideMerge(
          Provider.layer({ registry: Clients, scopes: { ...standardScopes, photos: [] } }),
        ),
      ),
    ),
    Layer.provideMerge(Offered.layer),
  )

const withoutResources = Effect.fnUntraced(function* <A, E, R>(
  effect: Effect.Effect<A, E, R>,
  left: ReadonlyArray<Resource>,
) {
  const offered = yield* Offered
  const before = yield* Ref.getAndSet(offered, left)

  return yield* Effect.ensuring(effect, Ref.set(offered, before))
})

const wide = {
  scope: "openid offline_access mail:read mail:send files",
  prompt: "consent",
}

const codeFor = Effect.fnUntraced(function* (
  by: Visitor,
  resources: ReadonlyArray<string>,
  changes: Readonly<Record<string, string>> = {},
) {
  const query = resources.map((each) => `&resource=${encodeURIComponent(each)}`).join("")
  const parameters = { ...wide, ...changes }
  const asked = yield* by.get(`${authorizeUrl(parameters)}${query}`)
  const consent = yield* by.post(`${interactionOf(asked)}/sign-in`, {
    username: "ada",
    password: "right",
  })
  const reply = yield* by.send(`${interactionOf(consent)}/consent`, {
    method: "POST",
    body: new URLSearchParams(parameters.scope.split(" ").map((scope) => ["scope", scope])),
  })

  return codeIn(reply)
})

const swap = (by: Visitor, code: string, resources: ReadonlyArray<string>, client = "web") =>
  by.send("/token", {
    method: "POST",
    headers: basic(client, secret),
    body: new URLSearchParams([
      ["grant_type", "authorization_code"],
      ["code", code],
      ["redirect_uri", Provider.callback],
      ...resources.map((each) => ["resource", each]),
    ]),
  })

const introspected = Effect.fnUntraced(function* (by: Visitor, token: string, client = "web") {
  const reply = yield* by.post("/introspect", { token }, basic(client, secret))

  return reply.json
})

const ask = (by: Visitor, client: string, changes: Readonly<Record<string, string>> = {}) =>
  by.post("/token", { grant_type: "client_credentials", ...changes }, basic(client, secret))

const errorIn = (reply: Reply) => reply.location.searchParams.get("error")

layer(siteWith())("resource indicators", (it) => {
  describe("a token", () => {
    it.effect("is for the resource asked for, with that resource's scopes", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = yield* codeFor(ada, [mail.id])
        const answered = yield* swap(ada, code, [])
        const given = yield* tokensIn(answered.json)
        const described = yield* introspected(ada, given.access_token)

        assert.strictEqual(given.scope, "mail:read mail:send")
        assert.isDefined(given.id_token)
        assert.include(described, { aud: mail.id, scope: "mail:read mail:send" })
      }),
    )

    it.effect("can be for several, and then be asked for one at a time", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = yield* codeFor(ada, [mail.id, files.id])
        const answered = yield* swap(ada, code, [])
        const both = yield* tokensIn(answered.json)
        const described = yield* introspected(ada, both.access_token)
        const one = yield* refresh(ada, both.refresh_token ?? "", { resource: files.id })
        const narrowed = yield* tokensIn(one.json)
        const about = yield* introspected(ada, narrowed.access_token)

        assert.deepInclude(described, { aud: [mail.id, files.id] })
        assert.strictEqual(narrowed.scope, "files")
        assert.include(about, { aud: files.id })
      }),
    )

    it.effect("can be narrowed when the code is exchanged", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = yield* codeFor(ada, [mail.id, files.id])
        const answered = yield* swap(ada, code, [files.id, files.id])
        const given = yield* tokensIn(answered.json)

        assert.strictEqual(given.scope, "files")
      }),
    )

    it.effect("for no resource is what it was, and can become one for a resource it covers", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = yield* codeFor(ada, [])
        const answered = yield* swap(ada, code, [])
        const given = yield* tokensIn(answered.json)
        const described = yield* introspected(ada, given.access_token)
        const info = yield* ada.get("/userinfo", bearer(given.access_token))
        const one = yield* refresh(ada, given.refresh_token ?? "", { resource: mail.id })
        const narrowed = yield* tokensIn(one.json)

        assert.strictEqual(given.scope, "openid offline_access mail:read mail:send files")
        assert.notProperty(described, "aud")
        assert.strictEqual(info.status, 200)
        assert.strictEqual(narrowed.scope, "mail:read mail:send")
      }),
    )

    it.effect("for a resource is not for userinfo", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = yield* codeFor(ada, [mail.id])
        const answered = yield* swap(ada, code, [])
        const { access_token } = yield* tokensIn(answered.json)
        const info = yield* ada.get("/userinfo", bearer(access_token))

        assert.strictEqual(info.status, 401)
      }),
    )

    it.effect("from the front channel keeps to the resource too", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, {
          client_id: "front",
          response_type: "id_token token",
          nonce: "n",
          scope: wide.scope,
          resource: files.id,
        })
        const fields = new URLSearchParams(reply.location.hash.slice(1))

        assert.strictEqual(fields.get("scope"), "files")
      }),
    )

    it.effect("of the app itself is for the resource asked for", () =>
      Effect.gen(function* () {
        const worker = yield* visitor
        const reply = yield* ask(worker, "worker", { resource: files.id })
        const { access_token, scope } = yield* tokensIn(reply.json)
        const described = yield* introspected(worker, access_token, "worker")

        assert.strictEqual(scope, "files")
        assert.include(described, { aud: files.id })
      }),
    )
  })

  describe("a resource", () => {
    it.effect.each([
      ["nobody knows", "https://unknown.example"],
      ["is not an absolute URI", "mail"],
      ["has a fragment", `${mail.id}#x`],
      ["the app has no scope for", photos.id],
    ] as const)(
      "that %s is refused, and so is the app's own token",
      Effect.fn(function* ([, resource]) {
        const ada = yield* visitor
        const asked = yield* ada.get(authorizeUrl({ ...wide, resource }))
        const own = yield* ask(ada, "worker", { resource })

        assert.strictEqual(errorIn(asked), "invalid_target")
        assert.include(own.json, { error: "invalid_target" })
      }),
    )

    it.effect("that was not granted is refused, and the code and refresh token live on", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = yield* codeFor(ada, [mail.id])
        const refusedCode = yield* swap(ada, code, [files.id])
        const answered = yield* swap(ada, code, [])
        const { refresh_token = "" } = yield* tokensIn(answered.json)
        const refusedRefresh = yield* refresh(ada, refresh_token, { resource: files.id })
        const refreshed = yield* refresh(ada, refresh_token)

        assert.include(refusedCode.json, { error: "invalid_target" })
        assert.include(refusedRefresh.json, { error: "invalid_target" })
        assert.strictEqual(answered.status, 200)
        assert.strictEqual(refreshed.status, 200)
      }),
    )

    it.effect("of a code of another app is never looked at", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = yield* codeFor(ada, [mail.id])
        const answered = yield* swap(ada, code, [], "web")
        const { refresh_token = "" } = yield* tokensIn(answered.json)
        const elsewhere = yield* visitor
        const again = yield* codeFor(elsewhere, [mail.id])
        const stolenCode = yield* swap(ada, again, [files.id], "reader")
        const stolenRefresh = yield* refresh(
          ada,
          refresh_token,
          { resource: files.id },
          basic("reader", secret),
        )

        assert.include(stolenCode.json, { error: "invalid_grant" })
        assert.include(stolenRefresh.json, { error: "invalid_grant" })
      }),
    )

    it.effect("whose scopes the person left out is refused, and the others still work", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const query = `&resource=${encodeURIComponent(mail.id)}&resource=${encodeURIComponent(files.id)}`
        const asked = yield* ada.get(
          `${authorizeUrl({ client_id: "careful", scope: "openid mail:read files" })}${query}`,
        )
        const consent = yield* ada.post(`${interactionOf(asked)}/sign-in`, {
          username: "ada",
          password: "right",
        })
        const reply = yield* ada.post(`${interactionOf(consent)}/consent`, { scope: "files" })
        const refused = yield* swap(ada, codeIn(reply), [mail.id], "careful")
        const answered = yield* swap(ada, codeIn(reply), [], "careful")
        const given = yield* tokensIn(answered.json)

        assert.include(refused.json, { error: "invalid_target" })
        assert.strictEqual(given.scope, "files")
      }),
    )

    it.effect("that has gone since is refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const code = yield* codeFor(ada, [mail.id])
        const refused = yield* withoutResources(swap(ada, code, []), [files])

        assert.include(refused.json, { error: "invalid_target" })
      }),
    )

    it.effect("can be in a signed request, as a list", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { jwks, signing } = yield* keyPair("k1")
        const { client_id, client_secret = "" } = yield* register(ada, { jwks })
        const request = yield* signed(signing, { resource: [photos.id], scope: "openid photos" })
        const consent = yield* signIn(ada, { client_id, request })
        const reply = yield* ada.post(`${interactionOf(consent)}/consent`, { scope: "photos" })
        const answered = yield* exchange(ada, codeIn(reply), {}, basic(client_id, client_secret))
        const given = yield* tokensIn(answered.json)
        const described = yield* ada.post(
          "/introspect",
          { token: given.access_token },
          basic(client_id, client_secret),
        )
        const muddled = yield* signed(signing, { resource: [1] })
        const refused = yield* ada.get(authorizeUrl({ client_id, request: muddled }))

        assert.include(described.json, { aud: photos.id, scope: "photos" })
        assert.strictEqual(errorIn(refused), "invalid_target")
      }),
    )
  })

  it.effect("announces the scopes, and works without them when the list cannot be read", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const known = yield* ada.get("/.well-known/openid-configuration")
      const down = yield* withoutResources(ada.get("/.well-known/openid-configuration"), [])
      const asked = yield* withoutResources(ada.get(authorizeUrl({ resource: mail.id })), [])

      assert.deepInclude(known.json, {
        scopes_supported: [
          "openid",
          "profile",
          "email",
          "address",
          "phone",
          "offline_access",
          "photos",
          "mail:read",
          "mail:send",
          "files",
        ],
      })
      assert.deepInclude(down.json, {
        scopes_supported: [
          "openid",
          "profile",
          "email",
          "address",
          "phone",
          "offline_access",
          "photos",
        ],
      })
      assert.strictEqual(errorIn(asked), "server_error")
    }),
  )

  it.effect("self-registered apps are given none of the resources' scopes", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id } = yield* register(ada)
      const asked = yield* ada.get(
        authorizeUrl({ client_id, scope: "mail:read", resource: mail.id }),
      )

      assert.strictEqual(errorIn(asked), "invalid_target")
    }),
  )
})

const verifiedHeader = Effect.fnUntraced(function* (token: string) {
  const { resolve } = yield* KeyStore

  return yield* Jwt.verifyWithKeySet(Schema.JsonObject, token, { algorithms: ["RS256"] }).pipe(
    Effect.provideService(Jwks.Jwks, Jwks.Jwks.of({ resolve })),
  )
})

layer(siteWith())("a JWT access token", (it) => {
  it.effect("says who it is for, of and from", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const code = yield* codeFor(ada, [mail.id], { client_id: "jwt" })
      const answered = yield* swap(ada, code, [], "jwt")
      const given = yield* tokensIn(answered.json)
      const { claims, protectedHeader } = yield* verifiedHeader(given.access_token)
      const idToken = yield* claimsOf(given.id_token)

      assert.strictEqual(protectedHeader.typ, "at+jwt")
      assert.deepInclude(claims, {
        iss: Provider.issuer,
        aud: mail.id,
        sub: idToken["sub"],
        client_id: "jwt",
        scope: "mail:read mail:send",
        iat: 0,
        exp: 3600,
        auth_time: 0,
        acr: "1",
        amr: ["pwd"],
      })
      assert.property(claims, "jti")
    }),
  )

  it.effect("is for the provider when no resource is asked for, and can be used and revoked", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const code = yield* codeFor(ada, [], { client_id: "jwt", scope: "openid email" })
      const answered = yield* swap(ada, code, [], "jwt")
      const { access_token } = yield* tokensIn(answered.json)
      const claims = yield* claimsOf(access_token)
      const info = yield* ada.get("/userinfo", bearer(access_token))
      const described = yield* introspected(ada, access_token, "jwt")
      yield* ada.post("/revoke", { token: access_token }, basic("jwt", secret))
      const after = yield* ada.get("/userinfo", bearer(access_token))

      assert.strictEqual(claims["aud"], Provider.issuer)
      assert.include(info.json, { email: "ada@example.com" })
      assert.include(described, { active: true })
      assert.strictEqual(after.status, 401)
    }),
  )

  it.effect("of the app itself is about the app", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const reply = yield* ask(worker, "jwt-worker", { scope: "files" })
      const { access_token } = yield* tokensIn(reply.json)
      const claims = yield* claimsOf(access_token)

      assert.include(claims, { sub: "jwt-worker", client_id: "jwt-worker", scope: "files" })
      assert.notProperty(claims, "auth_time")
    }),
  )

  it.effect("leaves out how the person signed in when nobody said", () =>
    Effect.gen(function* () {
      const clients = yield* ClientRegistry
      const grants = yield* Grants
      const issuer = yield* TokenIssuer
      const client = yield* clients
        .find(ClientId.make("jwt"))
        .pipe(Effect.flatMap(Effect.fromOption))
      const at = yield* DateTime.now
      const scopes = named("files")
      const grant = yield* grants.open({
        client: client.id,
        signIn: { account: Provider.account.id, at },
        scopes,
      })
      const access = { scopes, claims: {}, response: {}, bound: {} }
      const plan = { scopes, scheme: "Bearer" as const, access }
      const token = yield* issuer.issueAccess({ client, grant, plan })
      const claims = yield* claimsOf(token)

      assert.property(claims, "auth_time")
      assert.notProperty(claims, "acr")
      assert.notProperty(claims, "amr")
    }),
  )

  it.effect("is never a hint of who signed in", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const code = yield* codeFor(ada, [], { client_id: "jwt", scope: "openid" })
      const answered = yield* swap(ada, code, [], "jwt")
      const { access_token } = yield* tokensIn(answered.json)
      const reply = yield* ada.get(authorizeUrl({ id_token_hint: access_token }))

      assert.strictEqual(errorIn(reply), "invalid_request")
    }),
  )

  it.effect("is only for the apps that ask for it", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const code = yield* codeFor(ada, [])
      const answered = yield* swap(ada, code, [])
      const { access_token } = yield* tokensIn(answered.json)

      assert.match(access_token, /^[\w-]{43}$/)
    }),
  )
})

layer(siteWith({ algorithm: "ES384", audience: "https://api.example" }))(
  "a provider with its own audience and algorithm",
  (it) => {
    it.effect("uses them", () =>
      Effect.gen(function* () {
        const worker = yield* visitor
        const reply = yield* ask(worker, "jwt-worker", { scope: "files" })
        const { access_token } = yield* tokensIn(reply.json)
        const { claims, protectedHeader } = yield* Jwt.decodeUnverified(access_token)

        assert.strictEqual(protectedHeader.alg, "ES384")
        assert.strictEqual(claims["aud"], "https://api.example")
      }),
    )
  },
)

layer(siteWith({ algorithm: "PS256" }))("a provider that has no such key", (it) => {
  it.effect("gives no token", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const reply = yield* ask(worker, "jwt-worker", { scope: "files" })

      assert.include(reply.json, { error: "server_error" })
    }),
  )
})

describe("a fixed list of resources", () => {
  plain.effect("is kept as it is", () =>
    Effect.gen(function* () {
      const resources = yield* Resources
      const all = yield* resources.all

      assert.deepStrictEqual(all, [mail, files])
    }).pipe(Effect.provide(Resources.layerStatic([mail, files]))),
  )

  plain.effect("has every scope once", () =>
    Effect.gen(function* () {
      const other = Resource.make({ ...files, id: ResourceId.make("urn:other") })
      const refused = yield* Effect.flip(Layer.build(Resources.layerStatic([files, other])))

      assert.instanceOf(refused, SharedScope)
      assert.strictEqual(refused.message, "more than one resource has files")
    }).pipe(Effect.scoped),
  )
})
