import { Authentication } from "@effect-oidc/provider/client/Client"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/provider/client-documents/ClientKeys"
import type { ClaimSet } from "@effect-oidc/provider/account/Claims"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Scope } from "@effect-oidc/provider/identifier/Ids"
import { standardScopes } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { FederatedCredentials } from "@effect-oidc/provider/federated-credentials/FederatedCredentials"
import { ClientCredentialsGrant } from "@effect-oidc/provider/client-credentials/ClientCredentialsGrant"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Context, Effect, Layer, Schema } from "effect"
import { Site, visitor } from "../support/Browser.ts"
import { basic } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"
import { asserted, keyPair, signed } from "../support/Registered.ts"
import { fetches, layer as receiverLayer, publish } from "@effect-oidc/provider/testing/Receiver"

const { issuer, secret, webClient } = Provider

const platform = "https://platform.example"

const keysAt = "https://platform.example/keys"

const makeKeys = Effect.gen(function* () {
  const cluster = yield* keyPair("cluster")
  const stranger = yield* keyPair("cluster")

  return { cluster, stranger }
})

class Keys extends Context.Service<Keys, Effect.Success<typeof makeKeys>>()(
  "@effect-oidc/end-to-end/FederatedKeys",
) {
  static readonly layer = Layer.effect(Keys, Effect.orDie(makeKeys)).pipe(
    Layer.provide(BunCrypto.layer),
  )
}

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    const { cluster } = yield* Keys
    const machine = { grantTypes: ["client_credentials"], scopes: [Scope.make("jobs")] }
    const trusting = (identity: Readonly<Record<string, Schema.Json>>) => ({
      ...machine,
      metadata: {
        federated_identities: [
          { issuer: "https://unused.example", subject: "job", jwks: cluster.jwks },
          { issuer: platform, subject: "job", jwks: cluster.jwks, ...identity },
        ],
      },
    })

    return ClientRegistry.layerStatic([
      yield* webClient("worker", secret, trusting({})),
      yield* webClient("job", secret, trusting({})),
      yield* webClient("once", secret, trusting({ single_use: true })),
      yield* webClient("aimed", secret, trusting({ audience: "api://us" })),
      yield* webClient("keyless", secret, {
        ...machine,
        metadata: { federated_identities: [{ issuer: platform, subject: "job" }] },
      }),
      yield* webClient("remote", secret, {
        ...machine,
        metadata: {
          federated_identities: [{ issuer: platform, subject: "job", jwks_uri: keysAt }],
        },
      }),
      yield* webClient("plain", secret, machine),
      yield* webClient("front", secret, {
        ...trusting({}),
        authentication: Authentication.cases.Public.make({}),
        pkce: "Required",
      }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provideMerge(Keys.layer), Layer.provide(BunCrypto.layer))

const Assertions = Layer.mergeAll(ClientCredentialsGrant.layer, FederatedCredentials.layer).pipe(
  Layer.provide(ClientKeys.layer),
  Layer.provide(ClientDocuments.layer),
  Layer.provideMerge(receiverLayer),
)

const site = Site.layer.pipe(
  Layer.provideMerge(Assertions),
  Layer.provideMerge(
    Provider.layer({ registry: Clients, scopes: { ...standardScopes, jobs: [] } }),
  ),
  Layer.provideMerge(Keys.layer),
)

const tokenFor = Effect.fnUntraced(function* (changes: ClaimSet = {}) {
  const { cluster } = yield* Keys

  return yield* signed(cluster.signing, {
    iss: platform,
    sub: "job",
    aud: issuer,
    exp: 60,
    ...changes,
  })
})

const ask = Effect.fnUntraced(function* (
  token: string,
  client: Readonly<Record<string, string>> = { client_id: "worker" },
) {
  const worker = yield* visitor

  return yield* worker.post("/token", {
    grant_type: "client_credentials",
    ...asserted(token),
    ...client,
  })
})

const askAs = (client: string, changes: ClaimSet = {}) =>
  Effect.flatMap(tokenFor(changes), (token) => ask(token, { client_id: client }))

layer(site)("federated credentials", (it) => {
  it.effect("stand in for a secret, as often as the token lives", () =>
    Effect.gen(function* () {
      const token = yield* tokenFor()
      const first = yield* ask(token)
      const second = yield* ask(token)
      const unnamed = yield* ask(token, {})

      assert.deepStrictEqual([first.status, second.status, unnamed.status], [200, 200, 200])
    }),
  )

  it.effect("are taken once by a client that says so", () =>
    Effect.gen(function* () {
      const token = yield* tokenFor({ jti: "one" })
      const first = yield* ask(token, { client_id: "once" })
      const second = yield* ask(token, { client_id: "once" })
      const without = yield* askAs("once")

      assert.deepStrictEqual([first.status, second.status, without.status], [200, 401, 401])
    }),
  )

  it.effect("are for the audience a client names", () =>
    Effect.gen(function* () {
      const right = yield* askAs("aimed", { aud: ["other", "api://us"] })
      const ours = yield* askAs("aimed")

      assert.deepStrictEqual([right.status, ours.status], [200, 401])
    }),
  )

  it.effect("are checked with keys from an address", () =>
    Effect.gen(function* () {
      const { cluster } = yield* Keys
      yield* publish(keysAt, JSON.stringify(cluster.jwks))
      const reply = yield* askAs("remote")
      const asked = yield* fetches(keysAt)

      assert.strictEqual(reply.status, 200)
      assert.strictEqual(asked, 1)
    }),
  )

  it.effect.each([
    ["another issuer", { iss: "https://elsewhere.example" }],
    ["another subject", { sub: "other-job" }],
    ["another audience", { aud: "https://elsewhere.example" }],
    ["an expiry in the past", { exp: -31 }],
    ["a start in the future", { nbf: 60 }],
  ] as const)(
    "with %s are refused",
    Effect.fnUntraced(function* ([, changes]) {
      const reply = yield* askAs("worker", { ...changes })

      assert.strictEqual(reply.status, 401)
    }),
  )

  it.effect("by a key that is not the platform's are refused", () =>
    Effect.gen(function* () {
      const { stranger } = yield* Keys
      const forged = yield* signed(stranger.signing, {
        iss: platform,
        sub: "job",
        aud: issuer,
        exp: 60,
      })
      const reply = yield* ask(forged)

      assert.strictEqual(reply.status, 401)
    }),
  )

  it.effect("are refused for a client that trusts nobody, has no keys, or is public", () =>
    Effect.gen(function* () {
      const plain = yield* askAs("plain")
      const keyless = yield* askAs("keyless")
      const front = yield* askAs("front")

      assert.deepStrictEqual([plain.status, keyless.status, front.status], [401, 401, 401])
    }),
  )

  it.effect("cannot come beside a secret, and are not a method to register for", () =>
    Effect.gen(function* () {
      const token = yield* tokenFor()
      const worker = yield* visitor
      const both = yield* worker.post(
        "/token",
        { grant_type: "client_credentials", ...asserted(token) },
        basic("worker", secret),
      )
      const discovery = yield* worker.get("/.well-known/openid-configuration")

      assert.strictEqual(both.status, 400)
      assert.notInclude(JSON.stringify(discovery.json), "federated")
    }),
  )
})
