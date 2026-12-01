import { AccountProvider } from "../account/AccountProvider.ts"
import { Endings } from "../account/Endings.ts"
import { decide } from "../rule/Rule.ts"
import { endsBy } from "./Grant.ts"
import * as Lifecycle from "./Lifecycle.ts"
import { Grants, type GrantRefused, type GrantsUnavailable } from "./Grants.ts"
import {
  AccessToken,
  AccountId,
  AuthorizationCode,
  ClientId,
  CodeChallenge,
  CodeVerifier,
  GrantId,
  RefreshToken,
  SessionId,
} from "../identifier/Ids.ts"
import { Records } from "../storage/Records.ts"
import { assert, describe, it as unit, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Layer, Option, type Schema } from "effect"
import { TestClock } from "effect/testing"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "../testing/Failing.ts"
import { ada, callback, issuer, scopesNamed } from "../testing/Samples.ts"
import { BunCrypto } from "@effect/platform-bun"

const client = ClientId.make("web")

const scopes = scopesNamed("openid email offline_access")

const gone = AccountId.make("gone")

const Everyone = Failing.accounts(
  Layer.succeed(
    AccountProvider,
    AccountProvider.of({
      find: (id) => Effect.succeed(id === gone ? Option.none() : Option.some({ id, claims: {} })),
    }),
  ),
)

const Live = Layer.mergeAll(Grants.layer, Endings.layer).pipe(
  Layer.provide(Everyone),
  Layer.provideMerge(Secrets.layer),
  Layer.provide(ProviderConfig.layer({ issuer })),
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provide(BunCrypto.layer),
)

const open = Effect.fnUntraced(function* (session?: SessionId) {
  const grants = yield* Grants
  const at = yield* DateTime.now

  return yield* grants.open({
    client,
    signIn: { account: ada.id, at },
    scopes,
    binding: { redirectUri: callback },
    ...(session === undefined ? {} : { session }),
  })
})

const redemption = (code: AuthorizationCode) => ({
  code,
  client,
  redirectUri: callback,
  verifier: Option.none(),
})

layer(Live)("grants", (it) => {
  describe("under many requests at once", () => {
    it.effect("one code is redeemed at most once, and the race ends the grant", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* open()
        const code = yield* grants.issueCode(grant)
        const exits = yield* Effect.forEach(
          Array.from({ length: 20 }),
          () => Effect.exit(grants.redeem(redemption(code))),
          { concurrency: "unbounded" },
        )
        const won = exits.filter((exit) => exit._tag === "Success")
        const token = yield* grants.issueAccessToken(grant, scopes)
        const refused = yield* Effect.flip(grants.access(token))

        assert.strictEqual(won.length, 1)
        assert.include(refused, { _tag: "GrantRefused", reason: "Revoked" })
      }),
    )

    it.effect("one refresh token is rotated at most once", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* open()
        const token = yield* grants.issueRefreshToken(grant)
        const exits = yield* Effect.forEach(
          Array.from({ length: 20 }),
          () => Effect.exit(grants.rotate({ token, client })),
          { concurrency: "unbounded" },
        )

        assert.strictEqual(exits.filter((exit) => exit._tag === "Success").length, 1)
      }),
    )
  })

  describe("reading tokens", () => {
    it.effect("a refresh token reads as live until it is rotated or runs out", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* open()
        const token = yield* grants.issueRefreshToken(grant)
        const live = yield* grants.refresh(token)
        yield* grants.rotate({ token, client })
        const superseded = yield* Effect.flip(grants.refresh(token))

        assert.strictEqual(live.grant.id, grant.id)
        assert.strictEqual(
          DateTime.toEpochMillis(live.expiresAt) - DateTime.toEpochMillis(live.issuedAt),
          14 * 24 * 60 * 60 * 1000,
        )
        assert.include(superseded, { reason: "Superseded" })
      }),
    )

    it.effect("the life of a chain counts from its first token", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* open()
        const first = yield* grants.issueRefreshToken(grant)
        yield* TestClock.adjust("13 days")
        const rotated = yield* grants.rotate({ token: first, client })
        const second = yield* grants.issueRefreshToken(rotated)
        yield* TestClock.adjust("1 day")
        const late = yield* Effect.flip(grants.rotate({ token: second, client }))

        assert.include(late, { reason: "Expired" })
      }),
    )

    it.effect("an access token can be forgotten on its own", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* open()
        const kept = yield* grants.issueAccessToken(grant, scopes)
        const dropped = yield* grants.issueAccessToken(grant, scopes)
        yield* grants.forgetAccessToken(dropped)
        const refused = yield* Effect.flip(grants.access(dropped))
        const read = yield* grants.access(kept)

        assert.include(refused, { reason: "Unknown" })
        assert.strictEqual(read.grant.id, grant.id)
      }),
    )

    it.effect("tokens nobody issued are unknown", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const text = "a".repeat(43)
        const refusals = yield* Effect.all([
          Effect.flip(grants.access(AccessToken.make(text))),
          Effect.flip(grants.refresh(RefreshToken.make(text))),
          Effect.flip(grants.redeem(redemption(AuthorizationCode.make(text)))),
        ])

        refusals.map((refusal) => assert.include(refusal, { reason: "Unknown" }))
      }),
    )
  })

  it.effect("a code whose grant was deleted is unknown", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const records = yield* Records
      const grant = yield* open()
      const code = yield* grants.issueCode(grant)
      yield* records.remove({ table: "grants", key: grant.id })
      const refused = yield* Effect.flip(grants.redeem(redemption(code)))

      assert.include(refused, { reason: "Unknown" })
    }),
  )

  describe("revoking", () => {
    it.effect("ends every token of the grant and no other grant", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* open()
        const other = yield* open()
        const token = yield* grants.issueAccessToken(grant, scopes)
        const refresh = yield* grants.issueRefreshToken(grant)
        const untouched = yield* grants.issueAccessToken(other, scopes)
        yield* grants.revoke(grant.id)
        yield* grants.revoke(grant.id)
        const refusals = yield* Effect.all([
          Effect.flip(grants.access(token)),
          Effect.flip(grants.rotate({ token: refresh, client })),
        ])
        const read = yield* grants.access(untouched)

        refusals.map((refusal) => assert.include(refusal, { reason: "Revoked" }))
        assert.strictEqual(read.grant.id, other.id)
      }),
    )

    it.effect("a grant that does not exist changes nothing", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        yield* grants.revoke(GrantId.make("01a22baa-1952-74b8-b6da-b73d7bbfada1"))
      }),
    )
  })

  it.effect("without a redirect URI never redeem a code", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const at = yield* DateTime.now
      const grant = yield* grants.open({ client, signIn: { account: ada.id, at }, scopes })
      const code = yield* grants.issueCode(grant)
      const refused = yield* Effect.flip(grants.redeem(redemption(code)))

      assert.include(refused, { reason: "WrongRedirectUri" })
    }),
  )

  it.effect("are listed by account and by session", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const session = SessionId.make("01a22baa-1952-74b8-b6da-b73d7bbfada2")
      const grant = yield* open(session)
      const ofSession = yield* grants.ofSession(session)
      const ofAccount = yield* grants.ofAccount(ada.id)

      assert.deepStrictEqual(ofSession, [grant])
      assert.isTrue(ofAccount.some(({ id }) => id === grant.id))
    }),
  )
})

const reasonOf = (request: Parameters<Grants["Service"]["redeem"]>[0]) =>
  Effect.flatMap(Grants, (grants) =>
    Effect.map(Effect.flip(grants.redeem(request)), (error) =>
      error._tag === "GrantRefused" ? error.reason : error._tag,
    ),
  )

layer(Live)("a code", (it) => {
  const VERIFIER = CodeVerifier.make("v".repeat(43))

  const challenged = Effect.gen(function* () {
    const grants = yield* Grants
    const secrets = yield* Secrets
    const challenge = CodeChallenge.make(yield* secrets.hash(VERIFIER))
    const at = yield* DateTime.now
    const grant = yield* grants.open({
      client,
      signIn: { account: ada.id, at },
      scopes,
      binding: { redirectUri: callback, challenge },
    })

    return yield* grants.issueCode(grant)
  })

  it.effect("is redeemed by the app it is for, where it was asked for, with its verifier", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const code = yield* challenged
      const request = { ...redemption(code), verifier: Option.some(VERIFIER) }
      const other = Option.some(CodeVerifier.make("w".repeat(43)))
      const reasons = yield* Effect.all([
        reasonOf({ ...request, client: ClientId.make("other") }),
        reasonOf({ ...request, redirectUri: "https://app.example/other" }),
        reasonOf({ ...request, verifier: Option.none() }),
        reasonOf({ ...request, verifier: other }),
      ])
      const grant = yield* grants.redeem(request)
      const again = yield* reasonOf(request)
      const then = yield* reasonOf(request)

      assert.deepStrictEqual(reasons, [
        "WrongClient",
        "WrongRedirectUri",
        "WrongVerifier",
        "WrongVerifier",
      ])
      assert.strictEqual(grant.code, "Redeemed")
      assert.deepStrictEqual([again, then], ["Replayed", "Revoked"])
    }),
  )

  it.effect("without a challenge takes no verifier", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      const code = yield* grants.issueCode(grant)
      const reason = yield* reasonOf({ ...redemption(code), verifier: Option.some(VERIFIER) })

      assert.strictEqual(reason, "WrongVerifier")
    }),
  )

  it.effect("lasts a minute, and is known as long as its grant may be", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      const code = yield* grants.issueCode(grant)
      const coded = yield* grants.coded(code)
      yield* TestClock.adjust("60 seconds")
      const late = yield* reasonOf(redemption(code))
      const missing = yield* Effect.flip(grants.coded(AuthorizationCode.make("x".repeat(43))))

      assert.deepStrictEqual(coded, grant)
      assert.strictEqual(late, "Expired")
      assert.deepInclude(missing, { reason: "Unknown" })
    }),
  )
})

layer(Live)("a token", (it) => {
  it.effect("is of another client only when it was issued to it", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      const holder = ClientId.make("holder")
      const own = yield* grants.issueAccessToken(grant, scopes)
      const others = yield* grants.issueAccessToken(grant, [], { holder })

      assert.strictEqual((yield* grants.access(own)).holder, client)
      assert.strictEqual((yield* grants.access(others)).holder, holder)
    }),
  )

  it.effect("has the form, the claims and the life it is given, or an hour", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      const token = AccessToken.make("a.formatted.token")
      const claims: Readonly<Record<string, Schema.Json>> = { aud: "api" }
      const made = yield* grants.issueAccessToken(grant, scopes, {
        token: Option.some(token),
        claims,
        lifetime: Duration.seconds(5),
      })
      const { access } = yield* grants.access(made)
      const usual = yield* grants.issueAccessToken(grant, scopes)
      yield* TestClock.adjust("5 seconds")
      const late = yield* Effect.flip(grants.access(made))
      yield* TestClock.adjust("3594 seconds")
      const almost = yield* Effect.isSuccess(grants.access(usual))
      yield* TestClock.adjust("1 second")
      const over = yield* Effect.isSuccess(grants.access(usual))

      assert.strictEqual(made, token)
      assert.deepStrictEqual(access.claims, claims)
      assert.deepInclude(late, { reason: "Expired" })
      assert.deepStrictEqual([almost, over], [true, false])
    }),
  )

  it.effect("that refreshes keeps the key it is bound to, and its grant", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      const bound = yield* grants.issueRefreshToken(grant, { bound: { jkt: "k" } })
      const free = yield* grants.issueRefreshToken(grant)

      assert.deepStrictEqual(yield* grants.boundTo(bound), { jkt: "k" })
      assert.deepStrictEqual(yield* grants.boundTo(free), {})
      assert.deepStrictEqual(yield* grants.granted(bound), grant)
    }),
  )

  it.effect("that refreshes is only for its client, and using an old one ends the grant", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      const first = yield* grants.issueRefreshToken(grant)
      const stolen = yield* Effect.flip(
        grants.rotate({ token: first, client: ClientId.make("thief") }),
      )
      const rotated = yield* grants.rotate({ token: first, client })
      const reused = yield* Effect.flip(grants.rotate({ token: first, client }))
      const after = yield* Effect.flip(grants.active(grant.id))

      assert.strictEqual(rotated.generation, 1)
      assert.deepInclude(stolen, { reason: "WrongClient" })
      assert.deepInclude(reused, { reason: "Reused" })
      assert.deepInclude(after, { reason: "Revoked" })
    }),
  )
})

layer(Live)("a grant", (it) => {
  it.effect("is active until every token of it must have run out", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      yield* TestClock.adjust(Duration.days(14))
      const still = yield* grants.active(grant.id)
      yield* TestClock.adjust("1 hour")
      const over = yield* Effect.flip(grants.active(grant.id))

      assert.deepStrictEqual(still, grant)
      assert.deepInclude(over, { reason: "Expired" })
    }),
  )

  it.effect("keeps everything it was opened with", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const details = {
        client,
        scopes,
        nonce: "n",
        claims: { userinfo: { name: null } },
        extensions: { resource: ["api"] },
      }
      const grant = yield* grants.open(details)
      const kept = yield* grants.active(grant.id)

      assert.deepInclude(kept, details)
      assert.deepInclude(kept, { status: "Active", code: "Unused", generation: 0 })
    }),
  )

  it.effect("is unavailable while its records are down", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      const code = yield* grants.issueCode(grant)
      const token = yield* grants.issueAccessToken(grant, scopes)
      const refreshToken = yield* grants.issueRefreshToken(grant)
      const broken: ReadonlyArray<
        readonly [string, Effect.Effect<unknown, GrantRefused | GrantsUnavailable>]
      > = [
        ["insert grants", grants.open({ client, scopes })],
        ["insert codes", grants.issueCode(grant)],
        ["find codes", grants.redeem(redemption(code))],
        ["find grants", grants.redeem(redemption(code))],
        ["conflict", grants.redeem(redemption(code))],
        ["insert refresh-tokens", grants.issueRefreshToken(grant)],
        ["find refresh-tokens", grants.rotate({ token: refreshToken, client })],
        ["find refresh-tokens", grants.boundTo(refreshToken)],
        ["find access-tokens", grants.access(token)],
        ["remove access-tokens", grants.forgetAccessToken(token)],
        ["conflict", grants.revoke(grant.id)],
        ["tagged grants", grants.ofAccount(ada.id)],
        ["tagged grants", grants.ofSession(SessionId.make("01a22baa-1952-74b8-b6da-b73d7bbfada2"))],
      ]
      const errors = yield* Effect.forEach(broken, ([fault, effect]) =>
        Effect.flip(Effect.asVoid(Failing.during(fault, effect))),
      )

      errors.map(({ _tag }) => assert.strictEqual(_tag, "GrantsUnavailable"))
    }),
  )
})

layer(Live)("what is kept of a grant", (it) => {
  const kept = Effect.fnUntraced(function* (seconds: number) {
    const records = yield* Records

    return yield* records.purge(DateTime.makeUnsafe(seconds * 1000))
  })

  it.effect("is kept as long as it may be asked about, and no longer", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      yield* grants.issueCode(grant)
      yield* grants.issueAccessToken(grant, scopes)
      yield* grants.issueRefreshToken(grant)
      const fortnight = 14 * 86_400
      const purged = yield* Effect.forEach(
        [3599, 3600, fortnight - 1, fortnight, fortnight + 3599, fortnight + 3600],
        kept,
      )

      assert.deepStrictEqual(purged, [0, 1, 0, 1, 0, 2])
    }),
  )
})

describe("revoking by a client", () => {
  unit("is only for the grant's own", () => {
    const facts = { active: true, redeemed: false, generation: 0, grantClient: "web" }
    const own = decide(Lifecycle.revoke, { ...facts, client: "web" })
    const others = decide(Lifecycle.revoke, { ...facts, client: "other" })

    assert.deepStrictEqual([own.outcome, own.facts.active], ["Revoked", false])
    assert.deepStrictEqual([others.outcome, others.facts.active], ["WrongClient", true])
  })
})

layer(Live)("a grant whose sign-in has ended", (it) => {
  it.effect("is refused wherever it is used, while one that began after is not", () =>
    Effect.gen(function* () {
      const endings = yield* Endings
      const grants = yield* Grants
      const account = AccountId.make("hal")
      const at = yield* DateTime.now
      const openAs = (asOf?: number) =>
        grants.open({
          client,
          signIn: { account, at, ...(asOf === undefined ? {} : { asOf }) },
          scopes,
          binding: { redirectUri: callback },
        })
      const old = yield* openAs()
      const code = yield* grants.issueCode(old)
      const token = yield* grants.issueAccessToken(old, scopes)
      const refresh = yield* grants.issueRefreshToken(old)
      const before = yield* grants.active(old.id)
      const { times } = yield* endings.endAccount(account)
      const errors = yield* Effect.all([
        Effect.flip(grants.active(old.id)),
        Effect.flip(grants.access(token)),
        Effect.flip(grants.refresh(refresh)),
        Effect.flip(grants.redeem(redemption(code))),
        Effect.flip(grants.rotate({ token: refresh, client })),
      ])
      const fresh = yield* openAs(times)

      assert.strictEqual(before.id, old.id)
      errors.map((error) => assert.include(error, { _tag: "GrantRefused", reason: "Ended" }))
      assert.strictEqual((yield* grants.active(fresh.id)).id, fresh.id)
    }),
  )

  it.effect("is refused when its session was ended, unless it works offline", () =>
    Effect.gen(function* () {
      const endings = yield* Endings
      const grants = yield* Grants
      const account = AccountId.make("ivy")
      const at = yield* DateTime.now
      const session = SessionId.make("01890a5d-ac96-774b-bcce-b302099a8057")
      const openFor = (names: string) =>
        grants.open({ client, signIn: { account, at }, session, scopes: scopesNamed(names) })
      const online = yield* openFor("openid")
      const offline = yield* openFor("openid offline_access")
      const until = DateTime.addDuration(at, Duration.hours(1))
      yield* endings.endSession({ account, session, until })
      const error = yield* Effect.flip(grants.active(online.id))
      const working = yield* grants.active(offline.id)

      assert.include(error, { _tag: "GrantRefused", reason: "Ended" })
      assert.strictEqual(working.id, offline.id)
    }),
  )

  it.effect("is refused from the moment its session would have ended", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const at = yield* DateTime.now
      const until = DateTime.addDuration(at, Duration.minutes(1))
      const grant = yield* grants.open({
        client,
        signIn: { account: ada.id, at },
        scopes: scopesNamed("openid"),
        until,
      })
      yield* TestClock.adjust("59 seconds")
      const before = yield* grants.active(grant.id)
      yield* TestClock.adjust("1 second")
      const error = yield* Effect.flip(grants.active(grant.id))
      const later = DateTime.addDuration(until, Duration.minutes(1))

      assert.strictEqual(before.id, grant.id)
      assert.include(error, { _tag: "GrantRefused", reason: "Ended" })
      assert.deepStrictEqual([endsBy(grant, at), endsBy(grant, later)], [at, until])
      assert.deepStrictEqual(endsBy({ ...grant, until: later }, until), until)
      assert.deepStrictEqual(endsBy(yield* open(), later), later)
    }),
  )

  it.effect("is refused wherever it is used when its account is disabled or gone", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const at = yield* DateTime.now
      const grant = yield* grants.open({
        client,
        signIn: { account: gone, at },
        scopes,
        binding: { redirectUri: callback },
      })
      const code = yield* grants.issueCode(grant)
      const token = yield* grants.issueAccessToken(grant, scopes)
      const refresh = yield* grants.issueRefreshToken(grant)
      const errors = yield* Effect.all([
        Effect.flip(grants.active(grant.id)),
        Effect.flip(grants.access(token)),
        Effect.flip(grants.refresh(refresh)),
        Effect.flip(grants.redeem(redemption(code))),
        Effect.flip(grants.rotate({ token: refresh, client })),
      ])

      errors.map((error) => assert.include(error, { _tag: "GrantRefused", reason: "AccountGone" }))
    }),
  )

  it.effect("is not usable while that cannot be known", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* open()
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("find endings", grants.active(grant.id))),
        Effect.flip(Failing.during("accounts", grants.active(grant.id))),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "GrantsUnavailable"))
    }),
  )
})
