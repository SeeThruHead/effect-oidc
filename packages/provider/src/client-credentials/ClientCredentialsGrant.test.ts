import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { extensionEntry } from "../authorization/RequestExtensions.ts"
import { InvalidTarget } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { Grants } from "../grant/Grants.ts"
import * as Failing from "../testing/Failing.ts"
import * as Issuing from "../testing/Issuing.ts"
import { clientWith, publicClient, scopesNamed } from "../testing/Samples.ts"
import { ClientCredentialsGrant } from "./ClientCredentialsGrant.ts"

const Target = Layer.effectDiscard(
  Features.add([
    extensionEntry({
      name: "target",
      asksEveryTime: false,
      describe: () => [],
      read: ({ parameters, scopes }) =>
        parameters["target"] === "nowhere"
          ? new InvalidTarget({ description: "nowhere" })
          : Effect.succeedSome(scopes.length),
    }),
  ]),
)

const scopes = { openid: ["sub"], "jobs:read": [], "jobs:write": [], offline_access: [] }

const Live = ClientCredentialsGrant.layer.pipe(
  Layer.provideMerge(Target),
  Layer.provideMerge(Issuing.layer({ scopes })),
  Layer.provide(BunCrypto.layer),
)

const worker = clientWith({
  scopes: scopesNamed("openid jobs:read jobs:write offline_access unknown"),
})

const GRANT = "client_credentials"

layer(Live)("an app that asks for itself", (it) => {
  it.effect("gets every scope of its own that is about nobody, and no person's tokens", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const response = yield* Issuing.exchanged(GRANT, worker, {}, { key: "k" })
      const { access, grant } = yield* grants.access(response.access_token)

      assert.deepStrictEqual(response.scope, scopesNamed("jobs:read jobs:write"))
      assert.deepInclude(response, { token_type: "DPoP" })
      assert.notProperty(response, "refresh_token")
      assert.notProperty(response, "id_token")
      assert.notProperty(grant, "signIn")
      assert.deepStrictEqual(grant.extensions, { target: 2 })
      assert.deepStrictEqual(access.scopes, scopesNamed("jobs:read jobs:write"))
    }),
  )

  it.effect("gets what it asks for, once", () =>
    Effect.gen(function* () {
      const response = yield* Issuing.exchanged(GRANT, worker, {
        scope: "jobs:write jobs:write",
      })

      assert.deepStrictEqual(response.scope, scopesNamed("jobs:write"))
    }),
  )

  it.effect.each(["openid", "jobs:read openid", "offline_access", "unknown", "other", " "])(
    "does not get %o",
    Effect.fn(function* (scope) {
      assert.strictEqual(yield* Issuing.refused(GRANT, worker, { scope }), "InvalidScope")
    }),
  )

  it.effect("gets nothing when it has no scope of its own, or no proof of who it is", () =>
    Effect.gen(function* () {
      const bare = clientWith({ scopes: scopesNamed("openid") })
      const open = publicClient({ scopes: scopesNamed("jobs:read") })

      assert.strictEqual(yield* Issuing.refused(GRANT, bare, {}), "InvalidScope")
      assert.strictEqual(yield* Issuing.refused(GRANT, open, {}), "UnauthorizedClient")
    }),
  )

  it.effect("gets nothing that a rule or what it asks besides refuses", () =>
    Effect.gen(function* () {
      const tags = yield* Effect.all([
        Issuing.refused(GRANT, worker, { target: "nowhere" }),
        Issuing.refused(GRANT, worker, {}, { key: "refused" }),
        Failing.during("insert grants", Issuing.refused(GRANT, worker, {})),
      ])

      assert.deepStrictEqual(tags, ["InvalidTarget", "InvalidGrant", "ServerError"])
    }),
  )
})
