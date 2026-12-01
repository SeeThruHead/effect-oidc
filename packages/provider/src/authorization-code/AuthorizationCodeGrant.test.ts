import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { Grants } from "../grant/Grants.ts"
import { AccountId, ClientId, CodeChallenge, CodeVerifier } from "../identifier/Ids.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "../testing/Failing.ts"
import * as Issuing from "../testing/Issuing.ts"
import { callback, clientWith, scopesNamed } from "../testing/Samples.ts"
import { AuthorizationCodeGrant } from "./AuthorizationCodeGrant.ts"

const Live = AuthorizationCodeGrant.layer.pipe(
  Layer.provideMerge(Issuing.layer()),
  Layer.provide(BunCrypto.layer),
)

const verifier = CodeVerifier.make("v".repeat(43))

const coded = Effect.fnUntraced(function* (changes: Parameters<typeof Issuing.opened>[1] = {}) {
  const grants = yield* Grants
  const grant = yield* Issuing.opened("openid email", {
    binding: { redirectUri: callback },
    ...changes,
  })
  const code = yield* grants.issueCode(grant)

  return { grant, parameters: { code, redirect_uri: callback } }
})

const web = clientWith()

const GRANT = "authorization_code"

layer(Live)("an authorization code", (it) => {
  it.effect("is exchanged for tokens of what was granted", () =>
    Effect.gen(function* () {
      const { parameters } = yield* coded()
      const response = yield* Issuing.exchanged(GRANT, web, parameters, { key: "k" })

      assert.deepStrictEqual(response.scope, scopesNamed("openid email"))
      assert.deepInclude(response, { token_type: "DPoP", by: "k" })
      assert.property(response, "id_token")
    }),
  )

  it.effect("needs its verifier", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const challenge = CodeChallenge.make(yield* secrets.hash(verifier))
      const { parameters } = yield* coded({ binding: { redirectUri: callback, challenge } })
      const without = yield* Issuing.refused(GRANT, web, parameters)
      const malformed = yield* Issuing.refused(GRANT, web, { ...parameters, code_verifier: "x" })
      const isGood = yield* Effect.isSuccess(
        Issuing.exchanged(GRANT, web, { ...parameters, code_verifier: verifier }),
      )

      assert.deepStrictEqual([without, malformed, isGood], ["InvalidGrant", "InvalidRequest", true])
    }),
  )

  it.effect("is for one app and one address, and good once", () =>
    Effect.gen(function* () {
      const { parameters } = yield* coded()
      const other = clientWith({ id: ClientId.make("other") })
      const elsewhere = { ...parameters, redirect_uri: "https://app.example/other" }
      const tags = yield* Effect.all([
        Issuing.refused(GRANT, other, parameters),
        Issuing.refused(GRANT, web, elsewhere),
      ])
      yield* Issuing.exchanged(GRANT, web, parameters)
      const again = yield* Issuing.refused(GRANT, web, parameters)

      assert.deepStrictEqual([...tags, again], ["InvalidGrant", "InvalidGrant", "InvalidGrant"])
    }),
  )

  it.effect("of another app is refused before any rule sees it", () =>
    Effect.gen(function* () {
      const { parameters } = yield* coded()
      const other = clientWith({ id: ClientId.make("other") })
      const error = yield* Effect.flip(
        Issuing.exchanged(GRANT, other, parameters, { key: "refused" }),
      )

      assert.deepInclude(error, { description: "the authorization code is not valid" })
    }),
  )

  it.effect("is not used up by a request a rule refuses, or by another app", () =>
    Effect.gen(function* () {
      const { parameters } = yield* coded()
      yield* Issuing.refused(GRANT, web, parameters, { key: "refused" })
      yield* Issuing.refused(GRANT, clientWith({ id: ClientId.make("other") }), parameters)
      const isGood = yield* Effect.isSuccess(Issuing.exchanged(GRANT, web, parameters))

      assert.isTrue(isGood)
    }),
  )

  it.effect("that is none, or of somebody who is gone, is refused", () =>
    Effect.gen(function* () {
      const { parameters } = yield* coded({
        signIn: { account: AccountId.make("gone"), at: (yield* Issuing.opened("openid")).issuedAt },
      })
      const tags = yield* Effect.all([
        Issuing.refused(GRANT, web, { ...parameters, code: "x" }),
        Issuing.refused(GRANT, web, { ...parameters, code: "x".repeat(43) }),
        Issuing.refused(GRANT, web, { code: parameters.code }),
        Issuing.refused(GRANT, web, parameters),
      ])

      assert.deepStrictEqual(tags, [
        "InvalidGrant",
        "InvalidGrant",
        "InvalidRequest",
        "InvalidGrant",
      ])
    }),
  )

  it.effect("cannot be exchanged while the grants are down", () =>
    Effect.gen(function* () {
      const { parameters } = yield* coded()
      const tag = yield* Failing.during("find codes", Issuing.refused(GRANT, web, parameters))

      assert.strictEqual(tag, "ServerError")
    }),
  )
})
