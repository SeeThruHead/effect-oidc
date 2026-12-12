import { assert, layer } from "@effect/vitest"
import { Reply } from "../endpoint/Endpoint.ts"
import { Effect, Layer } from "effect"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { InvalidClient, InvalidDpopProof, InvalidGrant } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { AccessToken } from "../identifier/Ids.ts"
import * as Installed from "../testing/Installed.ts"
import { callWith, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { GrantTypes, TokenChecks, TokenEndpoint } from "./TokenEndpoint.ts"

const client = clientWith({ grantTypes: ["password", "broken", "missing"] })

const Authenticated = Layer.mock(ClientAuthentication, {
  methods: Effect.succeed(["client_secret_basic"]),
  authenticate: ({ parameters }) =>
    parameters["client_id"] === "web"
      ? Effect.succeed(client)
      : new InvalidClient({ description: "who?" }),
})

const Grants = Layer.effectDiscard(
  Features.add([
    GrantTypes.entry("password", ({ parameters, presented }) =>
      parameters["password"] === "right"
        ? Effect.succeed({
            access_token: AccessToken.make("a".repeat(43)),
            token_type: "Bearer" as const,
            expires_in: 60,
            scope: scopesNamed("openid email"),
            proof: presented.proofs["proof"] ?? "none",
          })
        : new InvalidGrant({ description: "wrong" }),
    ),
    GrantTypes.entry("unused", () => new InvalidGrant({ description: "never" })),
    TokenChecks.entry("proof", ({ presented }) =>
      presented.proofs["proof"] === "bad"
        ? new InvalidDpopProof({ description: "bad proof" })
        : Effect.void,
    ),
  ]),
)

const Live = TokenEndpoint.layer.pipe(
  Layer.provideMerge(Grants),
  Layer.provide([Authenticated, ProviderConfig.layer({ issuer })]),
  Layer.provideMerge(Features.Features.layer),
)

const right = { client_id: "web", grant_type: "password", password: "right" }

const ask = (parameters: Readonly<Record<string, string>>, proof?: string) =>
  Installed.replyOf("token", callWith(parameters, { proofs: proof === undefined ? {} : { proof } }))

layer(Live)("the token endpoint", (it) => {
  it.effect("answers with what the grant gives, written as JSON nobody keeps", () =>
    Effect.gen(function* () {
      const reply = yield* ask(right, "good")

      assert.deepStrictEqual(
        reply,
        Reply.cases.Document.make({
          caching: "Never",
          body: {
            access_token: "a".repeat(43),
            token_type: "Bearer",
            expires_in: 60,
            scope: "openid email",
            proof: "good",
          },
        }),
      )
    }),
  )

  it.effect.each([
    ["by nobody", { ...right, client_id: "eve" }, "invalid_client"],
    ["for no grant", { client_id: "web" }, "invalid_request"],
    ["for a grant that is not here", { ...right, grant_type: "missing" }, "unsupported_grant_type"],
    [
      "for a grant the client may not use",
      { ...right, grant_type: "unused" },
      "unauthorized_client",
    ],
    ["the grant refuses", { ...right, password: "wrong" }, "invalid_grant"],
  ] as const)(
    "refuses a request %s",
    Effect.fn(function* ([, parameters, code]) {
      const reply = yield* ask(parameters)

      assert.strictEqual(reply._tag, "Failed")
      assert.deepInclude(reply, { code, scheme: "Basic" })
    }),
  )

  it.effect("checks a request before the grant sees it", () =>
    Effect.gen(function* () {
      const reply = yield* ask({ ...right, password: "wrong" }, "bad")

      assert.deepInclude(reply, { code: "invalid_dpop_proof" })
    }),
  )

  it.effect("refuses a parameter that is there twice", () =>
    Effect.gen(function* () {
      const call = callWith({}, { parameters: [...Object.entries(right), ["password", "right"]] })
      const reply = yield* Installed.replyOf("token", call)

      assert.deepInclude(reply, { code: "invalid_request" })
    }),
  )

  it.effect("is announced with the grants and methods there are", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoint.Endpoints, "token")
      const told = yield* Installed.announced("token")

      assert.deepInclude(endpoint, { path: "/token", methods: ["POST"], crossOrigin: true })
      assert.deepStrictEqual(told, {
        token_endpoint: `${issuer}/token`,
        grant_types_supported: ["password", "unused"],
        token_endpoint_auth_methods_supported: ["client_secret_basic", "none"],
      })
    }),
  )
})
