import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { Grants, type NewAccess } from "../grant/Grants.ts"
import { ClientId } from "../identifier/Ids.ts"
import * as Failing from "../testing/Failing.ts"
import * as Issuing from "../testing/Issuing.ts"
import { clientWith, publicClient, scopesNamed } from "../testing/Samples.ts"
import { GRANT_TYPE, TokenExchangeGrant } from "./TokenExchangeGrant.ts"

const Live = TokenExchangeGrant.layer.pipe(
  Layer.provideMerge(Issuing.layer()),
  Layer.provide(BunCrypto.layer),
)

const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"

const JWT = "urn:ietf:params:oauth:token-type:jwt"

const api = clientWith({
  id: ClientId.make("api"),
  scopes: scopesNamed("openid offline_access read write more"),
  metadata: { token_exchange_from: ["web"] },
})

const subject = Effect.fnUntraced(function* (options: NewAccess = {}) {
  const grants = yield* Grants
  const grant = yield* Issuing.opened("openid offline_access read write other")
  const token = yield* grants.issueAccessToken(grant, scopesNamed("read"), options)

  return { grant, parameters: { subject_token: token, subject_token_type: ACCESS_TOKEN } }
})

const refusedWith = Effect.fnUntraced(function* (
  changes: Readonly<Record<string, string>>,
  client = api,
) {
  const { parameters } = yield* subject()

  return yield* Issuing.refused(GRANT_TYPE, client, { ...parameters, ...changes })
})

layer(Live)("a token that is exchanged", (it) => {
  it.effect("becomes one of the app that asked, for what both may have, and says who acts", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const { grant, parameters } = yield* subject()
      const response = yield* Issuing.exchanged(GRANT_TYPE, api, parameters, { key: "k" })
      const made = yield* grants.access(response.access_token)

      assert.deepInclude(response, {
        issued_token_type: ACCESS_TOKEN,
        token_type: "DPoP",
        expires_in: 3600,
        by: "k",
      })
      assert.deepStrictEqual(response.scope, scopesNamed("read write"))
      assert.notProperty(response, "refresh_token")
      assert.notProperty(response, "id_token")
      assert.deepStrictEqual([made.grant.id, made.holder], [grant.id, api.id])
      assert.deepStrictEqual(made.access.claims, { act: { sub: "api" }, cnf: { key: "k" } })
    }),
  )

  it.effect("keeps who acted before", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const { parameters } = yield* subject({ claims: { act: { sub: "first" } } })
      const response = yield* Issuing.exchanged(GRANT_TYPE, api, parameters)
      const { access } = yield* grants.access(response.access_token)

      assert.deepStrictEqual(access.claims["act"], { sub: "api", act: { sub: "first" } })
    }),
  )

  it.effect("lasts no longer than it would have", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const { parameters } = yield* subject({ lifetime: Duration.seconds(100) })
      yield* TestClock.adjust("40 seconds")
      const response = yield* Issuing.exchanged(GRANT_TYPE, api, parameters)
      const { access } = yield* grants.access(response.access_token)

      assert.strictEqual(response.expires_in, 60)
      assert.strictEqual(DateTime.toEpochMillis(access.expiresAt), 100_000)
    }),
  )

  it.effect("may be called a JWT, and asked for by its type", () =>
    Effect.gen(function* () {
      const { parameters } = yield* subject()
      const isGood = yield* Effect.isSuccess(
        Issuing.exchanged(GRANT_TYPE, api, {
          ...parameters,
          subject_token_type: JWT,
          requested_token_type: ACCESS_TOKEN,
        }),
      )

      assert.isTrue(isGood)
    }),
  )

  it.effect("gives what is asked for of what both may have", () =>
    Effect.gen(function* () {
      const { parameters } = yield* subject()
      const response = yield* Issuing.exchanged(GRANT_TYPE, api, { ...parameters, scope: "write" })

      assert.deepStrictEqual(response.scope, scopesNamed("write"))
    }),
  )

  it.effect.each(["openid", "offline_access", "more", "other", "read nothing", " "])(
    "does not give %o",
    Effect.fn(function* (scope) {
      assert.strictEqual(yield* refusedWith({ scope }), "InvalidScope")
    }),
  )

  it.effect("must be the app's own, or of one it trusts", () =>
    Effect.gen(function* () {
      const stranger = clientWith({ id: ClientId.make("stranger"), scopes: api.scopes })
      const muddled = clientWith({
        id: ClientId.make("muddled"),
        scopes: api.scopes,
        metadata: { token_exchange_from: "web" },
      })
      const own = clientWith({ scopes: api.scopes })
      const { parameters } = yield* subject()
      const { parameters: held } = yield* subject({ holder: stranger.id })
      const tags = yield* Effect.all([
        Issuing.refused(GRANT_TYPE, stranger, parameters),
        Issuing.refused(GRANT_TYPE, muddled, parameters),
        Issuing.refused(GRANT_TYPE, own, held),
      ])
      const isOwn = yield* Effect.isSuccess(Issuing.exchanged(GRANT_TYPE, own, parameters))
      const isHeld = yield* Effect.isSuccess(Issuing.exchanged(GRANT_TYPE, stranger, held))

      assert.deepStrictEqual(tags, ["InvalidGrant", "InvalidGrant", "InvalidGrant"])
      assert.deepStrictEqual([isOwn, isHeld], [true, true])
    }),
  )

  it.effect("that is bound needs the same key", () =>
    Effect.gen(function* () {
      const { parameters } = yield* subject({ claims: { cnf: { key: "k" } } })
      const { parameters: odd } = yield* subject({ claims: { cnf: 1 } })
      const tags = yield* Effect.all([
        Issuing.refused(GRANT_TYPE, api, parameters),
        Issuing.refused(GRANT_TYPE, api, parameters, { key: "other" }),
      ])
      const isGood = yield* Effect.isSuccess(
        Issuing.exchanged(GRANT_TYPE, api, parameters, { key: "k" }),
      )
      const isFree = yield* Effect.isSuccess(Issuing.exchanged(GRANT_TYPE, api, odd))

      assert.deepStrictEqual(tags, ["InvalidGrant", "InvalidGrant"])
      assert.deepStrictEqual([isGood, isFree], [true, true])
    }),
  )

  it.effect.each([
    [{ subject_token: "x" }, "InvalidGrant"],
    [{ subject_token: "x".repeat(43) }, "InvalidGrant"],
    [{ subject_token_type: "urn:ietf:params:oauth:token-type:id_token" }, "InvalidRequest"],
    [{ requested_token_type: JWT }, "InvalidRequest"],
    [{ actor_token: "x" }, "InvalidRequest"],
    [{ audience: "there" }, "InvalidTarget"],
  ] as const)(
    "is refused with %o",
    Effect.fn(function* ([changes, expected]) {
      assert.strictEqual(yield* refusedWith(changes), expected)
    }),
  )

  it.effect("is not for an app that cannot prove who it is", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* refusedWith({}, publicClient()), "UnauthorizedClient")
    }),
  )

  it.effect("is nothing when a rule refuses it, or the grants are down", () =>
    Effect.gen(function* () {
      const { parameters } = yield* subject()
      const tags = yield* Effect.all([
        Issuing.refused(GRANT_TYPE, api, parameters, { key: "refused" }),
        Failing.during("find access-tokens", Issuing.refused(GRANT_TYPE, api, parameters)),
      ])

      assert.deepStrictEqual(tags, ["InvalidGrant", "ServerError"])
    }),
  )
})
