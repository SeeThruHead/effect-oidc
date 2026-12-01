import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { Jwt } from "effect/jose"
import { ResponseTypes } from "../authorization/ResponseType.ts"
import { Grants } from "../grant/Grants.ts"
import { AccessToken, AuthorizationCode } from "../identifier/Ids.ts"
import * as Installed from "../testing/Installed.ts"
import * as Issuing from "../testing/Issuing.ts"
import { callback, clientWith, presentedWith } from "../testing/Samples.ts"
import { GrantTypes } from "../token/TokenEndpoint.ts"
import { Implicit, hybrid, implicit } from "./Implicit.ts"

const Live = Implicit.layer([...implicit, ...hybrid]).pipe(
  Layer.provideMerge(Issuing.layer()),
  Layer.provide(BunCrypto.layer),
)

const responded = Effect.fnUntraced(function* (name: string, client = clientWith()) {
  const { respond } = yield* Installed.entry(ResponseTypes, name)
  const grant = yield* Issuing.opened("openid email", { nonce: "n" })

  return yield* respond({
    client,
    grant,
    request: {
      client: client.id,
      responseType: name,
      target: { client: client.id, redirectUri: callback, mode: "fragment" },
      scopes: grant.scopes,
      prompts: [],
    },
  })
})

const claimsIn = Effect.fnUntraced(function* (token: string | undefined) {
  const { claims } = yield* Jwt.decodeUnverified(token ?? "")

  return claims
})

const TOKEN = ["access_token", "expires_in", "scope", "token_type"]

layer(Live)("a response in the front channel", (it) => {
  it.effect.each([
    ["id_token", ["id_token"], false, true],
    ["id_token token", ["id_token", ...TOKEN], false, true],
    ["code id_token", ["code", "id_token"], true, true],
    ["code token", ["code", ...TOKEN], true, false],
    ["code id_token token", ["code", "id_token", ...TOKEN], true, true],
  ] as const)(
    "of %s has that, and no more",
    Effect.fn(function* ([name, expected, issuesCode, needsNonce]) {
      const { respond: _, ...type } = yield* Installed.entry(ResponseTypes, name)
      const fields = yield* responded(name)

      assert.sameMembers(Object.keys(fields), [...expected])
      assert.deepStrictEqual(type, {
        defaultMode: "fragment",
        carriesTokens: true,
        needsNonce,
        issuesCode,
      })
    }),
  )

  describe("has", () => {
    it.effect("a token and a code that work", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const fields = yield* responded("code token")
        const { grant } = yield* grants.access(AccessToken.make(fields["access_token"] ?? ""))
        const coded = yield* grants.coded(AuthorizationCode.make(fields["code"] ?? ""))

        assert.strictEqual(coded.id, grant.id)
        assert.deepInclude(fields, {
          token_type: "Bearer",
          expires_in: "3600",
          scope: "openid email",
        })
      }),
    )

    it.effect("a token that lasts as long as the app says", () =>
      Effect.gen(function* () {
        const brief = clientWith({ metadata: { access_token_lifetime: 60 } })
        const fields = yield* responded("id_token token", brief)

        assert.strictEqual(fields["expires_in"], "60")
      }),
    )

    it.effect("an ID token about what comes with it, or about the person when nothing does", () =>
      Effect.gen(function* () {
        const alone = yield* Effect.flatMap(responded("id_token"), (fields) =>
          claimsIn(fields["id_token"]),
        )
        const whole = yield* Effect.flatMap(responded("code id_token token"), (fields) =>
          claimsIn(fields["id_token"]),
        )

        assert.deepInclude(alone, { nonce: "n", email: "ada@example.com" })
        assert.notProperty(alone, "at_hash")
        assert.notProperty(alone, "c_hash")
        assert.property(whole, "at_hash")
        assert.property(whole, "c_hash")
        assert.notProperty(whole, "email")
      }),
    )
  })

  it.effect("is refused when the app's tokens must be bound, which nothing here can do", () =>
    Effect.gen(function* () {
      const bound = clientWith({ metadata: { dpop_bound_access_tokens: true } })
      const error = yield* Effect.flip(responded("id_token token", bound))

      assert.strictEqual(error._tag, "ServerError")
    }),
  )

  it.effect("is never asked for at the token endpoint", () =>
    Effect.gen(function* () {
      const exchange = yield* Installed.entry(GrantTypes, "implicit")
      const presented = presentedWith()
      const error = yield* Effect.flip(
        exchange({ client: clientWith(), parameters: presented.parameters, presented }),
      )

      assert.strictEqual(error._tag, "UnauthorizedClient")
    }),
  )

  it.effect("is offered in the order it was given", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* Installed.names(ResponseTypes), [
        "id_token",
        "id_token token",
        "code id_token",
        "code token",
        "code id_token token",
      ])
    }),
  )
})
