import { Authentication } from "@effect-oidc/provider/client/Client"
import * as Features from "@effect-oidc/provider/feature/Features"
import { AccountProvider, releasedClaims } from "@effect-oidc/provider/account/AccountProvider"
import {
  ClientAuthentication,
  SecretChecks,
  EITHER_SECRET,
} from "@effect-oidc/provider/client/ClientAuthentication"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Scope } from "@effect-oidc/provider/identifier/Ids"
import { Parameters } from "@effect-oidc/provider/endpoint/Parameters"
import * as Provider from "@effect-oidc/provider/Provider"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Effect, Layer, Option, Redacted } from "effect"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import { bearer, tokens } from "../support/Flow.ts"
import { account, Foundation, secret, webClient } from "../support/Provider.ts"

const withDepartment = { ...account, scopes: { profile: ["department"] } }

layer(siteLayer({ accounts: AccountProvider.layerStatic([withDepartment]) }))(
  "an account's own claims",
  (test) => {
    test.effect("come with the scope the account names, and not otherwise", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const without = yield* tokens(ada)
        const plain = yield* ada.get("/userinfo", bearer(without.access_token))
        const withProfile = yield* tokens(ada, { scope: "openid profile" })
        const full = yield* ada.get("/userinfo", bearer(withProfile.access_token))

        assert.notProperty(plain.json, "department")
        assert.include(full.json, { department: "engines" })
      }),
    )
  },
)

describe("released claims", () => {
  it("are the configured ones when the account adds none", () => {
    assert.deepStrictEqual(releasedClaims(account, [Scope.make("email")], { email: ["email"] }), [
      "email",
    ])
  })
})

const Registry = Layer.unwrap(
  Effect.gen(function* () {
    const secrets = yield* Secrets
    const hash = yield* secrets.hash(secret)
    const either = yield* webClient("either", secret, {
      authentication: Authentication.cases.Confidential.make({
        method: EITHER_SECRET,
        secrets: [hash],
      }),
    })
    const basic = yield* webClient("basic", secret)

    return ClientRegistry.layerStatic([either, basic])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const OldSecrets = Layer.effectDiscard(
  Features.add([
    SecretChecks.entry("old", (client, presented) =>
      Effect.succeed(client.id === "basic" && Redacted.value(presented) === "an old secret"),
    ),
  ]),
)

const presentedAs = {
  basic: (client: string, plain: string) => ({
    authorization: Option.some(`Basic ${btoa(`${client}:${plain}`)}`),
    parameters: Parameters.make({}),
    proofs: {},
  }),
  post: (client: string, plain: string) => ({
    authorization: Option.none(),
    parameters: Parameters.make({ client_id: client, client_secret: plain }),
    proofs: {},
  }),
}

layer(
  OldSecrets.pipe(
    Layer.provideMerge(Provider.layer),
    Layer.provide(Foundation({ registry: Registry })),
  ),
)("client secrets", (test) => {
  test.effect.each([
    ["either", "basic", secret, true],
    ["either", "post", secret, true],
    ["either", "basic", "wrong", false],
    ["either", "post", "an old secret", false],
    ["basic", "basic", secret, true],
    ["basic", "basic", "an old secret", true],
    ["basic", "post", secret, false],
    ["basic", "post", "an old secret", false],
  ] as const)(
    "of %s sent by %s as %s: %s",
    Effect.fnUntraced(function* ([client, how, plain, isAccepted]) {
      const authentication = yield* ClientAuthentication
      const answer = yield* Effect.isSuccess(
        authentication.authenticate(presentedAs[how](client, plain)),
      )

      assert.strictEqual(answer, isAccepted)
    }),
  )
})
