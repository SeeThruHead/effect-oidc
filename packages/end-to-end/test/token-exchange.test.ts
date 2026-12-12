import { Authentication } from "@effect-oidc/provider/client/Client"
import type { ClaimSet } from "@effect-oidc/provider/account/Claims"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import { AccessToken, Scope } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { ClientCredentialsGrant } from "@effect-oidc/provider/client-credentials/ClientCredentialsGrant"
import {
  GRANT_TYPE,
  TokenExchangeGrant,
} from "@effect-oidc/provider/token-exchange/TokenExchangeGrant"
import { JwtAccessToken } from "@effect-oidc/provider/jwt-access-token/JwtAccessToken"
import { Certificates as Reader } from "@effect-oidc/provider/client-certificates/Certificates"
import { read } from "@effect-oidc/x509/Certificate"
import { ClientCertificates } from "@effect-oidc/provider/client-certificates/ClientCertificates"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ResourceIndicators } from "@effect-oidc/provider/resource-indicators/ResourceIndicators"
import {
  Resource,
  ResourceId,
  Resources,
} from "@effect-oidc/provider/resource-indicators/Resources"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { Site, visitor, type Visitor } from "../support/Browser.ts"
import * as Certificates from "@effect-oidc/x509/testing/Certificates"
import { basic, bearer, claimsOf, codeIn, exchange, signIn, tokensIn } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"

const { secret, webClient } = Provider

const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"

const HEADER = "x-client-cert"

const named = (names: string) => names.split(" ").map((name) => Scope.make(name))

const everything = named("openid offline_access email mail files")

const mail = Resource.make({ id: ResourceId.make("urn:mail"), scopes: [Scope.make("mail")] })

const files = Resource.make({ id: ResourceId.make("urn:files"), scopes: [Scope.make("files")] })

const api = (from: ReadonlyArray<string>, scopes: string, metadata: ClaimSet = {}) => ({
  grantTypes: [GRANT_TYPE],
  scopes: named(scopes),
  metadata: { token_exchange_from: from, ...metadata },
})

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStatic([
      yield* webClient("web", secret, {
        scopes: everything,
        grantTypes: ["authorization_code", "refresh_token", GRANT_TYPE],
      }),
      yield* webClient("bound", secret, {
        scopes: everything,
        grantTypes: ["authorization_code", GRANT_TYPE],
        metadata: { tls_client_certificate_bound_access_tokens: true },
      }),
      yield* webClient("machine", secret, {
        scopes: named("mail"),
        grantTypes: ["client_credentials"],
      }),
      yield* webClient("mailbox", secret, api(["web", "bound", "machine"], "openid mail files")),
      yield* webClient(
        "archive",
        secret,
        api(["mailbox"], "files", { access_token_format: "jwt" }),
      ),
      yield* webClient("stranger", secret, api([], "mail files")),
      yield* webClient("muddled", secret, {
        ...api([], "mail"),
        metadata: { token_exchange_from: 1 },
      }),
      yield* webClient("plain", secret, { scopes: everything }),
      yield* webClient("open", secret, {
        ...api(["web"], "mail"),
        authentication: Authentication.cases.Public.make({}),
        pkce: "Required",
      }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const site = Site.layerWith({ stateCookie: false, certificateHeader: HEADER }).pipe(
  Layer.provideMerge(
    Layer.mergeAll(
      TokenExchangeGrant.layer,
      ClientCredentialsGrant.layer,
      JwtAccessToken.layer(),
      ResourceIndicators.layer.pipe(Layer.provide(Resources.layerStatic([mail, files]))),
      ClientCertificates.layer({ trust: "VerifiedByProxy" }).pipe(
        Layer.provide([ClientDocuments.layer, Reader.layer(read)]),
      ),
    ).pipe(Layer.provideMerge(Provider.layer({ registry: Clients }))),
  ),
)

const tokenOf = Effect.fnUntraced(function* (
  by: Visitor,
  client = "web",
  headers: Record<string, string> = {},
  changes: Readonly<Record<string, string>> = {},
) {
  const reply = yield* signIn(by, { client_id: client, scope: "openid mail files", ...changes })
  const answered = yield* exchange(by, codeIn(reply), {}, { ...basic(client, secret), ...headers })
  const { access_token } = yield* tokensIn(answered.json)

  return access_token
})

const swap = (
  by: Visitor,
  client: string,
  subject_token: string,
  changes: Readonly<Record<string, string>> = {},
  headers: Record<string, string> = {},
) =>
  by.post(
    "/token",
    { grant_type: GRANT_TYPE, subject_token, subject_token_type: ACCESS_TOKEN, ...changes },
    { ...basic(client, secret), ...headers },
  )

const introspected = Effect.fnUntraced(function* (by: Visitor, client: string, token: string) {
  const reply = yield* by.post("/introspect", { token }, basic(client, secret))

  return reply.json
})

layer(site)("token exchange", (it) => {
  it.effect("gives an API a token of its own, for the person, saying who acts", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const token = yield* tokenOf(ada)
      const reply = yield* swap(ada, "mailbox", token, { scope: "files" })
      const given = yield* tokensIn(reply.json)
      const described = yield* introspected(ada, "mailbox", given.access_token)
      const others = yield* introspected(ada, "web", given.access_token)

      assert.include(reply.json, {
        issued_token_type: ACCESS_TOKEN,
        token_type: "Bearer",
        expires_in: 3600,
        scope: "files",
      })
      assert.notProperty(reply.json, "id_token")
      assert.notProperty(reply.json, "refresh_token")
      assert.deepInclude(described, {
        active: true,
        client_id: "mailbox",
        scope: "files",
        act: { sub: "mailbox" },
      })
      assert.deepStrictEqual(others, { active: false })
    }),
  )

  it.effect("remembers everyone who acted, in a token an API reads itself", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const token = yield* tokenOf(ada)
      const first = yield* swap(ada, "mailbox", token)
      const held = yield* tokensIn(first.json)
      const second = yield* swap(ada, "archive", held.access_token, { resource: files.id })
      const given = yield* tokensIn(second.json)
      const claims = yield* claimsOf(given.access_token)

      assert.strictEqual(held.scope, "mail files")
      assert.deepInclude(claims, {
        aud: files.id,
        client_id: "archive",
        scope: "files",
        act: { sub: "archive", act: { sub: "mailbox" } },
      })
    }),
  )

  it.effect("lets an app narrow a token of its own", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const token = yield* tokenOf(ada)
      const reply = yield* swap(ada, "web", token, { scope: "mail" })
      const given = yield* tokensIn(reply.json)
      const info = yield* ada.get("/userinfo", bearer(given.access_token))

      assert.strictEqual(given.scope, "mail")
      assert.strictEqual(info.status, 403)
    }),
  )

  it.effect("works for an app's own token, which has no person", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const own = yield* worker.post(
        "/token",
        { grant_type: "client_credentials" },
        basic("machine", secret),
      )
      const { access_token } = yield* tokensIn(own.json)
      const reply = yield* swap(worker, "mailbox", access_token)
      const given = yield* tokensIn(reply.json)

      assert.strictEqual(given.scope, "mail")
    }),
  )

  it.effect("ends no later than the token it came from, and dies with its grant", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const grants = yield* Grants
      const token = yield* tokenOf(ada)
      yield* TestClock.adjust("50 minutes")
      const reply = yield* swap(ada, "mailbox", token)
      const given = yield* tokensIn(reply.json)
      const before = yield* introspected(ada, "mailbox", given.access_token)
      const { grant } = yield* grants.access(AccessToken.make(token))
      yield* grants.revoke(grant.id)
      const after = yield* introspected(ada, "mailbox", given.access_token)
      const late = yield* swap(ada, "mailbox", token)

      assert.include(reply.json, { expires_in: 600 })
      assert.include(before, { active: true })
      assert.deepStrictEqual(after, { active: false })
      assert.include(late.json, { error: "invalid_grant" })
    }),
  )

  it.effect("gives a token only its holder can revoke", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const token = yield* tokenOf(ada)
      const reply = yield* swap(ada, "mailbox", token)
      const given = yield* tokensIn(reply.json)
      yield* ada.post("/revoke", { token: given.access_token }, basic("web", secret))
      const kept = yield* introspected(ada, "mailbox", given.access_token)
      yield* ada.post("/revoke", { token: given.access_token }, basic("mailbox", secret))
      const gone = yield* introspected(ada, "mailbox", given.access_token)
      const original = yield* introspected(ada, "web", token)

      assert.include(kept, { active: true })
      assert.deepStrictEqual(gone, { active: false })
      assert.include(original, { active: true })
    }),
  )

  it.effect("keeps to the resource the person was asked about", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const token = yield* tokenOf(ada, "web", {}, { resource: mail.id })
      const other = yield* swap(ada, "mailbox", token, { resource: files.id })
      const same = yield* swap(ada, "mailbox", token)
      const given = yield* tokensIn(same.json)

      assert.include(other.json, { error: "invalid_target" })
      assert.strictEqual(given.scope, "mail")
    }),
  )

  it.effect("of a bound token needs what it is bound to", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const certificate = { [HEADER]: Certificates.worker }
      const token = yield* tokenOf(ada, "bound", certificate)
      const stolen = yield* swap(ada, "mailbox", token)
      const own = yield* swap(ada, "bound", token, { scope: "mail" }, certificate)

      assert.include(stolen.json, { error: "invalid_grant" })
      assert.include(own.json, { scope: "mail" })
    }),
  )

  it.effect.each([
    ["stranger", {}, "invalid_grant"],
    ["muddled", {}, "invalid_grant"],
    ["plain", {}, "unauthorized_client"],
    ["mailbox", { scope: "openid" }, "invalid_scope"],
    ["mailbox", { scope: "email" }, "invalid_scope"],
    ["mailbox", { scope: " " }, "invalid_scope"],
    ["mailbox", { actor_token: "x" }, "invalid_request"],
    ["mailbox", { audience: "files" }, "invalid_target"],
    ["mailbox", { subject_token: "nothing" }, "invalid_grant"],
    ["mailbox", { subject_token: "a".repeat(43) }, "invalid_grant"],
    ["mailbox", { subject_token_type: "urn:x" }, "invalid_request"],
    ["mailbox", { requested_token_type: "urn:x" }, "invalid_request"],
  ] as const)(
    "by %s with %o is refused as %s",
    Effect.fn(function* ([client, changes, code]) {
      const ada = yield* visitor
      const token = yield* tokenOf(ada)
      const reply = yield* swap(ada, client, token, changes)

      assert.include(reply.json, { error: code })
    }),
  )

  it.effect("is not for an app that cannot prove who it is", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const token = yield* tokenOf(ada)
      const reply = yield* ada.post("/token", {
        grant_type: GRANT_TYPE,
        client_id: "open",
        subject_token: token,
        subject_token_type: ACCESS_TOKEN,
      })

      assert.include(reply.json, { error: "unauthorized_client" })
    }),
  )
})
