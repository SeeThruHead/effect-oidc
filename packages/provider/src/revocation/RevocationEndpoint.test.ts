import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import { Endpoints, Reply } from "../endpoint/Endpoint.ts"
import { InvalidClient } from "../endpoint/OAuthError.ts"
import { Grants } from "../grant/Grants.ts"
import { ClientId } from "../identifier/Ids.ts"
import * as Failing from "../testing/Failing.ts"
import * as Installed from "../testing/Installed.ts"
import * as Issuing from "../testing/Issuing.ts"
import { callWith, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { RevocationEndpoint } from "./RevocationEndpoint.ts"

const clients = [clientWith(), clientWith({ id: ClientId.make("other") })]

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

const Live = RevocationEndpoint.layer.pipe(
  Layer.provide(Authenticated),
  Layer.provideMerge(Issuing.layer({ clients })),
  Layer.provide(BunCrypto.layer),
)

const revoked = (parameters: Readonly<Record<string, string>>) =>
  Installed.replyOf("revocation", callWith({ client_id: "web", ...parameters }))

const issued = Effect.gen(function* () {
  const grants = yield* Grants
  const grant = yield* Issuing.opened("openid offline_access")
  const access = yield* grants.issueAccessToken(grant, scopesNamed("openid"))
  const refresh = yield* grants.issueRefreshToken(grant)

  return { access, refresh }
})

const alive = Effect.fnUntraced(function* ({ access, refresh }: Effect.Success<typeof issued>) {
  const grants = yield* Grants

  return [
    yield* Effect.isSuccess(grants.access(access)),
    yield* Effect.isSuccess(grants.refresh(refresh)),
  ]
})

const empty = Reply.cases.Empty.make({})

layer(Live)("a token that is given up", (it) => {
  it.effect("is gone by itself when it is an access token", () =>
    Effect.gen(function* () {
      const tokens = yield* issued
      const reply = yield* revoked({ token: tokens.access })

      assert.deepStrictEqual(reply, empty)
      assert.deepStrictEqual(yield* alive(tokens), [false, true])
    }),
  )

  it.effect("takes every token of its grant with it when it is a refresh token", () =>
    Effect.gen(function* () {
      const tokens = yield* issued
      const reply = yield* revoked({ token: tokens.refresh })

      assert.deepStrictEqual(reply, empty)
      assert.deepStrictEqual(yield* alive(tokens), [false, false])
    }),
  )

  it.effect("stays when it is another app's, and nobody is told", () =>
    Effect.gen(function* () {
      const tokens = yield* issued
      const replies = yield* Effect.all([
        revoked({ client_id: "other", token: tokens.access }),
        revoked({ client_id: "other", token: tokens.refresh }),
        revoked({ token: "x" }),
        revoked({ token: "x".repeat(43) }),
      ])

      replies.map((reply) => assert.deepStrictEqual(reply, empty))
      assert.deepStrictEqual(yield* alive(tokens), [true, true])
    }),
  )

  it.effect("must be there, and its app must prove itself", () =>
    Effect.gen(function* () {
      const none = yield* revoked({})
      const nobody = yield* revoked({ client_id: "nobody", token: "x" })

      assert.deepInclude(none, { code: "invalid_request", scheme: "Basic" })
      assert.deepInclude(nobody, { code: "invalid_client" })
    }),
  )

  it.effect("is not said to be gone while the grants are down", () =>
    Effect.gen(function* () {
      const { access } = yield* issued
      const reply = yield* Failing.during("find access-tokens", revoked({ token: access }))

      assert.deepInclude(reply, { code: "server_error" })
    }),
  )

  it.effect("is announced", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoints, "revocation")

      assert.deepInclude(endpoint, { path: "/revoke", methods: ["POST"], crossOrigin: true })
      assert.deepStrictEqual(yield* Installed.announced("revocation"), {
        revocation_endpoint: `${issuer}/revoke`,
        revocation_endpoint_auth_methods_supported: ["client_secret_basic", "none"],
      })
    }),
  )
})
