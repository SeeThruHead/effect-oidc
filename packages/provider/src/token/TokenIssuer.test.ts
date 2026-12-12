import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Layer, Option } from "effect"
import { Jwt } from "effect/jose"
import { InvalidGrant } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { Grants, type NewGrant } from "../grant/Grants.ts"
import { AccessToken, ClientId } from "../identifier/Ids.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import { ada, clientWith, presentedWith, publicClient, scopesNamed } from "../testing/Samples.ts"
import { AccessTokenFormats } from "./AccessTokenFormats.ts"
import { ConfirmationKinds, Confirmations } from "./Confirmations.ts"
import { IdTokens } from "./IdTokens.ts"
import { TokenIssuer } from "./TokenIssuer.ts"
import { TokenRules, type TokenRequest } from "./TokenRules.ts"
import { TokenSigner } from "./TokenSigner.ts"

const formatted = AccessToken.make("f".repeat(43))

const Rules = Layer.effectDiscard(
  Features.add([
    ConfirmationKinds.entry("jkt", { scheme: "DPoP", confirms: () => Effect.succeed(true) }),
    TokenRules.entry("key", ({ presented }) => {
      const key = presented.proofs["key"]

      return Effect.succeed(key === undefined ? {} : { bound: { jkt: key } })
    }),
    TokenRules.entry("narrow", ({ presented }) => {
      const { scope, refuse } = presented.parameters
      if (refuse !== undefined) return new InvalidGrant({ description: "refused" })

      return Effect.succeed(
        scope === undefined
          ? {}
          : { scopes: scopesNamed(scope), claims: { aud: "api" }, response: { extra: true } },
      )
    }),
    AccessTokenFormats.entry("first", ({ client, claims, expiresAt, issuedAt }) => {
      const lifetime = DateTime.distance(issuedAt, expiresAt)
      if (client.id !== "formatted") return Effect.succeedNone
      if (claims["aud"] !== "api") return Effect.succeedNone
      if (!Duration.equals(lifetime, Duration.hours(1))) return Effect.succeedNone

      return Effect.succeedSome(formatted)
    }),
  ]),
)

const Live = TokenIssuer.layer.pipe(
  Layer.provideMerge(
    Layer.mergeAll(IdTokens.layer, Confirmations.layer, Grants.layer, Rules).pipe(
      Layer.provideMerge(TokenSigner.layer),
    ),
  ),
  Layer.provideMerge(Foundation.layer()),
  Layer.provideMerge(BunCrypto.layer),
)

const opened = Effect.fnUntraced(function* (scopes: string, changes: Partial<NewGrant> = {}) {
  const grants = yield* Grants

  return yield* grants.open({
    client: ClientId.make("web"),
    signIn: { account: ada.id, at: yield* DateTime.now },
    scopes: scopesNamed(scopes),
    ...changes,
  })
})

const requested = Effect.fnUntraced(function* (
  scopes: string,
  presented = presentedWith(),
  client = clientWith(),
  changes: Partial<NewGrant> = {},
) {
  const grant = yield* opened(scopes, changes)
  const request: TokenRequest = { client, grant, scopes: grant.scopes, presented }

  return request
})

const planned = Effect.fnUntraced(function* (request: TokenRequest) {
  const issuer = yield* TokenIssuer

  return yield* issuer.plan(request)
})

type Issuing = Partial<Parameters<TokenIssuer["Service"]["issue"]>[0]>

const issued = Effect.fnUntraced(function* (request: TokenRequest, changes: Issuing = {}) {
  const issuer = yield* TokenIssuer
  const plan = yield* issuer.plan(request)

  return yield* issuer.issue({ ...request, plan, ...changes })
})

const withProof = (key: string, parameters = {}) => presentedWith(parameters, { proofs: { key } })

layer(Live)("a plan", (it) => {
  it.effect("is for what was asked, when no rule says otherwise", () =>
    Effect.gen(function* () {
      const request = yield* requested("openid jobs")
      const plan = yield* planned(request)

      assert.deepStrictEqual(plan, {
        scopes: scopesNamed("openid jobs"),
        scheme: "Bearer",
        access: { scopes: scopesNamed("openid jobs"), claims: {}, response: {}, bound: {} },
      })
    }),
  )

  it.effect("is what the rules make of it, and keeps what was asked beside", () =>
    Effect.gen(function* () {
      const request = yield* requested("openid jobs", withProof("k", { scope: "jobs" }))
      const plan = yield* planned(request)

      assert.deepStrictEqual(plan, {
        scopes: scopesNamed("openid jobs"),
        scheme: "DPoP",
        access: {
          scopes: scopesNamed("jobs"),
          claims: { aud: "api" },
          response: { extra: true },
          bound: { jkt: "k" },
        },
      })
    }),
  )

  it.effect("is refused when a rule refuses it", () =>
    Effect.gen(function* () {
      const request = yield* requested("openid", presentedWith({ refuse: "1" }))
      const error = yield* Effect.flip(planned(request))

      assert.strictEqual(error._tag, "InvalidGrant")
      assert.deepInclude(error, { description: "refused" })
    }),
  )

  it.effect("keeps to the key a grant is bound to", () =>
    Effect.gen(function* () {
      const request = yield* requested("openid", withProof("k"))
      const same = yield* planned({ ...request, bound: { jkt: "k" } })
      const error = yield* Effect.flip(planned({ ...request, bound: { jkt: "other" } }))

      assert.strictEqual(same.scheme, "DPoP")
      assert.strictEqual(error._tag, "InvalidGrant")
      assert.include(error.description, "another key")
    }),
  )

  it.effect("is not made for a client whose tokens must be bound, when nothing binds them", () =>
    Effect.gen(function* () {
      const client = clientWith({ metadata: { dpop_bound_access_tokens: true } })
      const unbound = yield* requested("openid", presentedWith(), client)
      const bound = yield* requested("openid", withProof("k"), client)
      const error = yield* Effect.flip(planned(unbound))
      const plan = yield* planned(bound)

      assert.strictEqual(error._tag, "ServerError")
      assert.deepStrictEqual(plan.access.bound, { jkt: "k" })
    }),
  )
})

layer(Live)("what is issued", (it) => {
  it.effect("is an access token for an hour, and no more than was asked for", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const request = yield* requested("jobs")
      const response = yield* issued(request)
      const { access, holder } = yield* grants.access(response.access_token)

      assert.deepStrictEqual(Object.keys(response).toSorted(), [
        "access_token",
        "expires_in",
        "scope",
        "token_type",
      ])
      assert.deepInclude(response, { token_type: "Bearer", expires_in: 3600 })
      assert.deepStrictEqual(access.scopes, scopesNamed("jobs"))
      assert.strictEqual(holder, request.client.id)
      assert.strictEqual(DateTime.toEpochMillis(access.expiresAt), 3_600_000)
    }),
  )

  it.effect("carries what the rules added", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const request = yield* requested("openid jobs", withProof("k", { scope: "jobs" }))
      const response = yield* issued(request)
      const { access } = yield* grants.access(response.access_token)

      assert.deepInclude(response, { extra: true, token_type: "DPoP" })
      assert.deepStrictEqual(response.scope, scopesNamed("jobs"))
      assert.deepStrictEqual(access.claims, { aud: "api", cnf: { jkt: "k" } })
      assert.isString(response.id_token)
    }),
  )

  it.effect("is in the format of the first that has one for it", () =>
    Effect.gen(function* () {
      const client = clientWith({ id: ClientId.make("formatted") })
      const request = yield* requested("jobs", presentedWith({ scope: "jobs" }), client)
      const other = yield* requested("jobs", presentedWith(), client)
      const response = yield* issued(request)
      const plain = yield* issued(other)

      assert.strictEqual(response.access_token, formatted)
      assert.notStrictEqual(plain.access_token, formatted)
    }),
  )

  it.effect("is held by the client it was issued to, whoever the grant is of", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const other = clientWith({ id: ClientId.make("other") })
      const request = yield* requested("jobs", presentedWith(), other)
      const response = yield* issued(request)
      const { grant, holder } = yield* grants.access(response.access_token)

      assert.deepStrictEqual([grant.client, holder], [ClientId.make("web"), other.id])
    }),
  )

  it.effect("lasts no longer than the client says, or than it is told", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const brief = { access_token_lifetime: 60 }
      const request = yield* requested("jobs", presentedWith(), clientWith({ metadata: brief }))
      const response = yield* issued(request)
      const until = DateTime.makeUnsafe(5000)
      const shorter = yield* issued(request, { until })
      const longer = yield* issued(request, { until: DateTime.makeUnsafe(90_000) })
      const ends = yield* Effect.forEach([response, shorter, longer], ({ access_token }) =>
        Effect.map(grants.access(access_token), ({ access }) =>
          DateTime.toEpochMillis(access.expiresAt),
        ),
      )

      assert.strictEqual(response.expires_in, 60)
      assert.deepStrictEqual(ends, [60_000, 5000, 60_000])
    }),
  )

  it.effect("outlives neither its grant's end nor the session that is, ID token included", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const now = yield* DateTime.now
      const until = DateTime.addDuration(now, Duration.millis(30_500))
      const request = yield* requested("openid", undefined, undefined, { until })
      const { access_token, expires_in, id_token = "" } = yield* issued(request)
      const { access } = yield* grants.access(access_token)
      const { claims } = yield* Jwt.decodeUnverified(id_token)

      assert.strictEqual(expires_in, 30)
      assert.deepStrictEqual(access.expiresAt, until)
      assert.strictEqual(claims["exp"], Math.floor(DateTime.toEpochMillis(until) / 1000))
    }),
  )

  it.effect("has a refresh token when the grant allows one, unless one is kept", () =>
    Effect.gen(function* () {
      const request = yield* requested("jobs offline_access")
      const asked = yield* issued(request, { refreshToken: "New" })
      const usual = yield* issued(request)
      const kept = yield* issued(request, { refreshToken: "Kept" })

      assert.property(asked, "refresh_token")
      assert.property(usual, "refresh_token")
      assert.notProperty(kept, "refresh_token")
    }),
  )

  it.effect("has a refresh token that lasts as long as the client says", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const client = clientWith({ metadata: { refresh_token_lifetime: 60 } })
      const request = yield* requested("offline_access", presentedWith(), client)
      const { refresh_token } = yield* issued(request)
      const token = Option.getOrThrow(Option.fromUndefinedOr(refresh_token))
      const { expiresAt } = yield* grants.refresh(token)

      assert.strictEqual(DateTime.toEpochMillis(expiresAt), 60_000)
    }),
  )

  it.effect("has a refresh token bound to the key only when the client has no secret", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const boundFor = Effect.fnUntraced(function* (client: ReturnType<typeof clientWith>) {
        const request = yield* requested("offline_access", withProof("k"), client)
        const { refresh_token } = yield* issued(request)

        return yield* grants.boundTo(Option.getOrThrow(Option.fromUndefinedOr(refresh_token)))
      })

      assert.deepStrictEqual(yield* boundFor(publicClient()), { jkt: "k" })
      assert.deepStrictEqual(yield* boundFor(clientWith()), {})
    }),
  )

  it.effect("has an ID token about the access token when openid was asked for", () =>
    Effect.gen(function* () {
      const request = yield* requested("openid")
      const { id_token = "" } = yield* issued(request)
      const { claims } = yield* Jwt.decodeUnverified(id_token)

      assert.property(claims, "at_hash")
      assert.notProperty(claims, "urn:openid:params:jwt:claim:rt_hash")
    }),
  )

  it.effect("that is pushed has an ID token about the refresh token and the push", () =>
    Effect.gen(function* () {
      const pushedWith = { "urn:openid:params:jwt:claim:auth_req_id": "r" }
      const whole = yield* requested("openid offline_access")
      const bare = yield* requested("openid")
      const read = Effect.fnUntraced(function* (request: TokenRequest) {
        const { id_token = "" } = yield* issued(request, { pushedWith })
        const { claims } = yield* Jwt.decodeUnverified(id_token)

        return claims
      })
      const told = yield* read(whole)
      const without = yield* read(bare)

      assert.deepInclude(told, pushedWith)
      assert.property(told, "urn:openid:params:jwt:claim:rt_hash")
      assert.deepInclude(without, pushedWith)
      assert.notProperty(without, "urn:openid:params:jwt:claim:rt_hash")
    }),
  )

  it.effect("is nothing when the grants are down or the person is gone", () =>
    Effect.gen(function* () {
      const request = yield* requested("openid offline_access")
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("insert access-tokens", issued(request))),
        Effect.flip(Failing.during("insert refresh-tokens", issued(request))),
        Effect.flip(Failing.during("account gone", issued(request))),
      ])

      assert.deepStrictEqual(
        errors.map(({ _tag }) => _tag),
        ["GrantsUnavailable", "GrantsUnavailable", "AccountGone"],
      )
    }),
  )
})
