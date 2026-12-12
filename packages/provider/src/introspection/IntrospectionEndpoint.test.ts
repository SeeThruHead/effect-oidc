import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import { Endpoints, Reply } from "../endpoint/Endpoint.ts"
import { InvalidClient } from "../endpoint/OAuthError.ts"
import { Grants } from "../grant/Grants.ts"
import { ClientId } from "../identifier/Ids.ts"
import * as Failing from "../testing/Failing.ts"
import * as Installed from "../testing/Installed.ts"
import * as Issuing from "../testing/Issuing.ts"
import { callWith, clientWith, issuer, publicClient, scopesNamed } from "../testing/Samples.ts"
import { IntrospectionEndpoint, type MayIntrospect } from "./IntrospectionEndpoint.ts"

const clients = [clientWith(), clientWith({ id: ClientId.make("api") }), publicClient()]

const Authenticated = Layer.mock(ClientAuthentication, {
  methods: Effect.succeed(["client_secret_basic"]),
  authenticate: ({ parameters }) =>
    Effect.mapError(
      Effect.fromOption(
        Option.fromUndefinedOr(clients.find(({ id }) => id === parameters["client_id"])),
      ),
      () => new InvalidClient({ description: "who?" }),
    ),
})

const live = (options?: { readonly mayIntrospect: MayIntrospect }) =>
  IntrospectionEndpoint.layer(options).pipe(
    Layer.provide(Authenticated),
    Layer.provideMerge(Issuing.layer({ clients })),
    Layer.provide(BunCrypto.layer),
  )

const told = Effect.fnUntraced(function* (parameters: Readonly<Record<string, string>>) {
  const reply = yield* Installed.replyOf(
    "introspection",
    callWith({ client_id: "web", ...parameters }),
  )

  return Reply.guards.Document(reply) ? reply.body : reply
})

const inactive = { active: false }

layer(live())("a token that is asked about", (it) => {
  it.effect("is described to its app", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      yield* TestClock.setTime(5900)
      const grant = yield* Issuing.opened("openid email")
      const token = yield* grants.issueAccessToken(grant, scopesNamed("email"), {
        claims: { aud: "api", cnf: { key: "k" } },
      })

      assert.deepStrictEqual(yield* told({ token }), {
        active: true,
        scope: "email",
        client_id: "web",
        sub: "ada",
        iss: issuer,
        iat: 5,
        exp: 3605,
        token_type: "DPoP",
        aud: "api",
        cnf: { key: "k" },
      })
      yield* TestClock.setTime(0)
    }),
  )

  it.effect("that refreshes lasts as long as its chain, and has no type", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* Issuing.opened("openid offline_access")
      const token = yield* grants.issueRefreshToken(grant)

      assert.deepStrictEqual(yield* told({ token }), {
        active: true,
        scope: "openid offline_access",
        client_id: "web",
        sub: "ada",
        iss: issuer,
        iat: 0,
        exp: 14 * 86_400,
      })
    }),
  )

  it.effect("of nobody has no subject", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* grants.open({ client: ClientId.make("web"), scopes: [] })
      const token = yield* grants.issueAccessToken(grant, [])
      const described = yield* told({ token })

      assert.deepInclude(described, { active: true, token_type: "Bearer" })
      assert.notProperty(described, "sub")
    }),
  )

  it.effect("is only inactive when it is unknown, over, another's or of an app that is gone", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* Issuing.opened("openid")
      const token = yield* grants.issueAccessToken(grant, scopesNamed("openid"))
      const gone = yield* grants.issueAccessToken(grant, [], { holder: ClientId.make("web") })
      const answers = yield* Effect.all([
        told({ token: "x" }),
        told({ token: "x".repeat(43) }),
        told({ client_id: "api", token }),
        Failing.during("no clients", told({ token: gone })),
      ])
      yield* TestClock.adjust("1 hour")
      const late = yield* told({ token })

      ;[...answers, late].map((answer) => assert.deepStrictEqual(answer, inactive))
    }),
  )

  it.effect("is told of only to an app that proves who it is", () =>
    Effect.gen(function* () {
      const open = yield* told({ client_id: "native", token: "x" })
      const nobody = yield* told({ client_id: "nobody", token: "x" })
      const none = yield* told({})

      assert.deepInclude(open, { code: "unauthorized_client", scheme: "Basic" })
      assert.deepInclude(nobody, { code: "invalid_client" })
      assert.deepInclude(none, { code: "invalid_request" })
    }),
  )

  it.effect("is not called inactive while the grants are down", () =>
    Effect.gen(function* () {
      const token = "x".repeat(43)
      const answers = yield* Effect.all([
        Failing.during("find access-tokens", told({ token })),
        Failing.during("find refresh-tokens", told({ token })),
      ])

      answers.map((answer) => assert.deepInclude(answer, { code: "server_error" }))
    }),
  )

  it.effect("is asked about at an address that is announced", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoints, "introspection")

      assert.deepInclude(endpoint, { path: "/introspect", methods: ["POST"] })
      assert.notProperty(endpoint, "crossOrigin")
      assert.deepStrictEqual(yield* Installed.announced("introspection"), {
        introspection_endpoint: `${issuer}/introspect`,
        introspection_endpoint_auth_methods_supported: ["client_secret_basic"],
      })
    }),
  )
})

const mayIntrospect: MayIntrospect = ({ id }, { claims, grant, holder }) =>
  id === "api" && claims["aud"] === "api" && grant.client === holder

layer(live({ mayIntrospect }))("who may ask", (it) => {
  it.effect("can be said", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* Issuing.opened("openid")
      const token = yield* grants.issueAccessToken(grant, [], { claims: { aud: "api" } })
      const other = yield* grants.issueAccessToken(grant, [])

      assert.deepInclude(yield* told({ client_id: "api", token }), { active: true })
      assert.deepStrictEqual(yield* told({ client_id: "api", token: other }), inactive)
      assert.deepStrictEqual(yield* told({ token }), inactive)
    }),
  )
})
