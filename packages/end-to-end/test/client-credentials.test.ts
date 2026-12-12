import { Authentication } from "@effect-oidc/provider/client/Client"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import { AccountId, ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import { standardScopes } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { IdTokens } from "@effect-oidc/provider/token/IdTokens"
import { ClientCredentialsGrant } from "@effect-oidc/provider/client-credentials/ClientCredentialsGrant"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { Site, visitor, type Visitor } from "../support/Browser.ts"
import { basic, bearer, tokensIn } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"

const { secret, webClient } = Provider

const named = (names: string) => names.split(" ").map((name) => Scope.make(name))

const machine = {
  grantTypes: ["client_credentials"],
  scopes: named("jobs reports retired openid email offline_access"),
}

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStatic([
      yield* webClient("worker", secret, machine),
      yield* webClient("ada", secret, machine),
      yield* webClient("people", secret, { ...machine, scopes: named("openid email") }),
      yield* webClient("web", secret),
      yield* webClient("front", secret, {
        ...machine,
        authentication: Authentication.cases.Public.make({}),
        pkce: "Required",
      }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const site = Site.layer.pipe(
  Layer.provideMerge(
    ClientCredentialsGrant.layer.pipe(
      Layer.provideMerge(
        Provider.layer({
          registry: Clients,
          scopes: { ...standardScopes, jobs: [], reports: [] },
        }),
      ),
    ),
  ),
)

const ask = (by: Visitor, client: string, changes: Readonly<Record<string, string>> = {}) =>
  by.post("/token", { grant_type: "client_credentials", ...changes }, basic(client, secret))

layer(site)("client credentials", (it) => {
  it.effect("give a client its own scopes, or the ones it asks for, and no person's token", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const all = yield* ask(worker, "worker")
      const some = yield* ask(worker, "worker", { scope: "reports" })
      const whole = yield* tokensIn(all.json)
      const part = yield* tokensIn(some.json)

      assert.deepStrictEqual([whole.scope, part.scope], ["jobs reports", "reports"])
      assert.notProperty(all.json, "id_token")
      assert.notProperty(all.json, "refresh_token")
    }),
  )

  it.effect.each([
    ["worker", { scope: "openid" }, "invalid_scope"],
    ["worker", { scope: "jobs offline_access" }, "invalid_scope"],
    ["worker", { scope: "jobs nothing" }, "invalid_scope"],
    ["people", {}, "invalid_scope"],
    ["web", {}, "unauthorized_client"],
  ] as const)(
    "for %s asking %o are refused as %s",
    Effect.fnUntraced(function* ([client, changes, code]) {
      const worker = yield* visitor
      const reply = yield* ask(worker, client, changes)

      assert.strictEqual(reply.status, 400)
      assert.include(reply.json, { error: code })
    }),
  )

  it.effect("are not for a client that cannot prove who it is", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const reply = yield* worker.post("/token", {
        grant_type: "client_credentials",
        client_id: "front",
      })

      assert.include(reply.json, { error: "unauthorized_client" })
    }),
  )

  it.effect("never make a client the person who has its id", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const grants = yield* Grants
      const reply = yield* ask(worker, "ada")
      const { access_token } = yield* tokensIn(reply.json)
      const info = yield* worker.get("/userinfo", bearer(access_token))
      const described = yield* worker.post(
        "/introspect",
        { token: access_token },
        basic("ada", secret),
      )
      const theirs = yield* grants.ofAccount(AccountId.make("ada"))

      assert.strictEqual(info.status, 403)
      assert.include(described.json, { active: true, client_id: "ada", scope: "jobs reports" })
      assert.notProperty(described.json, "sub")
      assert.deepStrictEqual(theirs, [])
    }),
  )

  it.effect("have no person to show even if the scope were there", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const grants = yield* Grants
      const idTokens = yield* IdTokens
      const registry = yield* ClientRegistry
      const client = ClientId.make("ada")
      const found = Option.getOrThrow(yield* registry.find(client))
      const grant = yield* grants.open({ client, scopes: named("openid email") })
      const token = yield* grants.issueAccessToken(grant, grant.scopes)
      const info = yield* worker.get("/userinfo", bearer(token))
      const signed = yield* Effect.flip(idTokens.sign({ client: found, grant }))

      assert.strictEqual(info.status, 401)
      assert.strictEqual(signed._tag, "AccountGone")
    }),
  )

  it.effect("can be revoked like any token", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const reply = yield* ask(worker, "worker")
      const { access_token } = yield* tokensIn(reply.json)
      yield* worker.post("/revoke", { token: access_token }, basic("worker", secret))
      const described = yield* worker.post(
        "/introspect",
        { token: access_token },
        basic("worker", secret),
      )

      assert.deepStrictEqual(described.json, { active: false })
    }),
  )
})
