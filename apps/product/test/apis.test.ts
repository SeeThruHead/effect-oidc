import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Discovery } from "@effect-oidc/provider/discovery/Discovery"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import { AccessToken, Scope, type ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Parameters } from "@effect-oidc/provider/endpoint/Parameters"
import { TokenEndpoint } from "@effect-oidc/provider/token/TokenEndpoint"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { ResourceId } from "@effect-oidc/provider/resource-indicators/Resources"
import { assert, layer } from "@effect/vitest"
import { Effect, Option, Redacted } from "effect"
import { Jwt } from "effect/jose"
import { RpcTest } from "effect/rpc"
import { AdminRpcs } from "../src/api/Contract.ts"
import { Apis, type ApiDetails } from "../src/apis/Apis.ts"
import { AuditEvent, AuditLog } from "../src/audit/AuditLog.ts"
import { ClientAccess, type ClientSettings } from "../src/clients/Clients.ts"
import * as Product from "./Product.ts"

const { person } = Product

const details = (name: string): ApiDetails => ({
  name,
  identifier: ResourceId.make(`https://${name}.example`),
  scopes: [Scope.make(`${name}:read`), Scope.make(`${name}:write`)],
})

const settings = (changes: Partial<ClientSettings> = {}): ClientSettings => ({
  name: "Worker",
  redirectUris: [RedirectUri.make("https://worker.example/cb")],
  postLogoutRedirectUris: [],
  isPublic: false,
  pkce: "Required",
  consent: "Implicit",
  access: ClientAccess.cases.Everyone.make({}),
  ...changes,
})

const tokenFor = Effect.fnUntraced(function* (
  client: ClientId,
  secret: Option.Option<Redacted.Redacted>,
  resource: string,
) {
  const endpoint = yield* TokenEndpoint
  const plain = Redacted.value(yield* Effect.fromOption(secret))

  return yield* endpoint.token({
    authorization: Option.some(`Basic ${btoa(`${client}:${plain}`)}`),
    parameters: Parameters.make({ grant_type: "client_credentials", resource }),
    proofs: {},
  })
})

layer(Product.layer)("APIs", (it) => {
  const admin = RpcTest.makeClient(AdminRpcs)

  it.effect("are added, changed and removed, and each change is in the audit log", () =>
    Effect.gen(function* () {
      const rest = yield* admin
      const audit = yield* AuditLog
      const discovery = yield* Discovery
      const root = yield* person("apis-root", { admin: true })
      const api = yield* rest["apis.create"]({ details: details("notes") }, root.as)
      const renamed = { ...api, name: "Notes", scopes: [Scope.make("notes:all")] } as const
      yield* rest["apis.update"]({ api: renamed }, root.as)
      const listed = yield* rest["apis.list"](undefined, root.as)
      const { scopes_supported } = yield* discovery.document
      yield* rest["apis.remove"]({ id: api.id }, root.as)
      const none = yield* rest["apis.list"](undefined, root.as)
      const entries = yield* audit.ofAccount(root.user.id)

      assert.deepStrictEqual(listed, [renamed])
      assert.include(scopes_supported, "notes:all")
      assert.notInclude(scopes_supported, "notes:read")
      assert.deepStrictEqual(none, [])
      assert.deepStrictEqual(
        entries.map(({ event }) => event),
        Array.from({ length: 3 }, () => AuditEvent.cases.ApiChanged.make({ api: api.id })),
      )
    }),
  )

  it.effect("never share an identifier or a scope, with each other or with sign-in", () =>
    Effect.gen(function* () {
      const rest = yield* admin
      const root = yield* person("apis-strict", { admin: true })
      const one = yield* rest["apis.create"]({ details: details("one") }, root.as)
      const two = yield* rest["apis.create"]({ details: details("two") }, root.as)
      const refusals = yield* Effect.all([
        Effect.flip(rest["apis.create"]({ details: details("one") }, root.as)),
        Effect.flip(
          rest["apis.create"](
            { details: { ...details("three"), scopes: [Scope.make("one:read")] } },
            root.as,
          ),
        ),
        Effect.flip(
          rest["apis.create"](
            { details: { ...details("three"), scopes: [Scope.make("email")] } },
            root.as,
          ),
        ),
        Effect.flip(rest["apis.update"]({ api: { ...two, identifier: one.identifier } }, root.as)),
      ])
      const listed = yield* rest["apis.list"](undefined, root.as)

      assert.deepStrictEqual(
        refusals.map((refusal) => ("reason" in refusal ? refusal.reason : "")),
        [
          "another API has that identifier",
          "the scope one:read is already in use",
          "the scope email is already in use",
          "another API has that identifier",
        ],
      )
      assert.deepStrictEqual(listed, [one, two])
    }),
  )

  it.effect(
    "are used by an app that was given their scopes, as itself, with a token they read",
    () =>
      Effect.gen(function* () {
        const rest = yield* admin
        const grants = yield* Grants
        const root = yield* person("apis-user", { admin: true })
        const api = yield* rest["apis.create"]({ details: details("jobs") }, root.as)
        const made = yield* rest["clients.create"](
          {
            settings: settings({
              machine: true,
              readableTokens: true,
              apiScopes: [Scope.make("jobs:read")],
            }),
          },
          root.as,
        )
        const other = yield* rest["clients.create"](
          { settings: settings({ machine: true }) },
          root.as,
        )
        const forPeople = yield* rest["clients.create"](
          { settings: settings({ apiScopes: [Scope.make("jobs:read")] }) },
          root.as,
        )
        const given = yield* tokenFor(made.client.id, made.secret, api.identifier)
        const { claims } = yield* Jwt.decodeUnverified(given.access_token)
        const { access } = yield* grants.access(AccessToken.make(given.access_token))
        const refused = yield* Effect.flip(tokenFor(other.client.id, other.secret, api.identifier))
        const asItself = yield* Effect.flip(
          tokenFor(forPeople.client.id, forPeople.secret, api.identifier),
        )

        assert.deepInclude(claims, {
          aud: api.identifier,
          sub: made.client.id,
          scope: "jobs:read",
        })
        assert.deepStrictEqual(access.scopes, [Scope.make("jobs:read")])
        assert.strictEqual(refused._tag, "InvalidScope")
        assert.strictEqual(asItself._tag, "UnauthorizedClient")
      }),
  )

  it.effect("that are gone are not given to an app that still has their scopes", () =>
    Effect.gen(function* () {
      const rest = yield* admin
      const registry = yield* ClientRegistry
      const apis = yield* Apis
      const root = yield* person("apis-gone", { admin: true })
      const api = yield* apis.create(details("old"))
      const made = yield* rest["clients.create"](
        { settings: settings({ machine: true, apiScopes: [Scope.make("old:read")] }) },
        root.as,
      )
      yield* apis.remove(api.id)
      const client = yield* registry.find(made.client.id)
      const refused = yield* Effect.flip(tokenFor(made.client.id, made.secret, api.identifier))

      assert.isTrue(Option.isSome(client))
      assert.strictEqual(refused._tag, "InvalidScope")
    }),
  )
})
