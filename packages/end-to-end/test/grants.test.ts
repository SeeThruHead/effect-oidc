import { Grants } from "@effect-oidc/provider/grant/Grants"
import {
  AccessToken,
  AuthorizationCode,
  ClientId,
  GrantId,
  RefreshToken,
  SessionId,
} from "@effect-oidc/provider/identifier/Ids"
import { Records } from "@effect-oidc/provider/storage/Records"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Option } from "effect"
import { TestClock } from "effect/testing"
import { account, callback, layer as providerLayer, scopes } from "../support/Provider.ts"

const client = ClientId.make("web")

const open = Effect.fnUntraced(function* (session?: SessionId) {
  const grants = yield* Grants
  const at = yield* DateTime.now

  return yield* grants.open({
    client,
    signIn: { account: account.id, at },
    scopes,
    binding: { redirectUri: RedirectUri.make(callback) },
    ...(session === undefined ? {} : { session }),
  })
})

const redemption = (code: AuthorizationCode) => ({
  code,
  client,
  redirectUri: callback,
  verifier: Option.none(),
})

layer(providerLayer())("grants", (it) => {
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
      const grant = yield* grants.open({ client, signIn: { account: account.id, at }, scopes })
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
      const ofAccount = yield* grants.ofAccount(account.id)

      assert.deepStrictEqual(ofSession, [grant])
      assert.isTrue(ofAccount.some(({ id }) => id === grant.id))
    }),
  )
})
