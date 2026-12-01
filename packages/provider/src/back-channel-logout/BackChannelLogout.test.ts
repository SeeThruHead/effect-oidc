import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option, Ref } from "effect"
import { Jwt } from "effect/jose"
import { TestClock } from "effect/testing"
import { ClientId, SessionId } from "../identifier/Ids.ts"
import { Logout, LogoutSteps, type Ended } from "../logout/Logout.ts"
import { Records } from "../storage/Records.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import * as Time from "../testing/Time.ts"
import * as Receiver from "../testing/Receiver.ts"
import { ada, aSession, clientWith, issuer } from "../testing/Samples.ts"
import { TokenSigner } from "../token/TokenSigner.ts"
import { BackChannelLogout } from "./BackChannelLogout.ts"

const told = (id: string, backchannel_logout_uri: string | number) =>
  clientWith({ id: ClientId.make(id), metadata: { backchannel_logout_uri } })

const a = told("a", "https://a.example/out")

const b = told("b", "https://b.example/out")

const Live = BackChannelLogout.layer.pipe(
  Layer.provide(Layer.mock(Logout, {})),
  Layer.provideMerge(Layer.mergeAll(TokenSigner.layer, Receiver.layer)),
  Layer.provideMerge(Foundation.layer({ clients: [a, b] })),
  Layer.provide(BunCrypto.layer),
)

const later = SessionId.make("01890a5d-ac96-774b-bcce-b302099a8057")

const ended = Effect.fnUntraced(function* (
  clients: ReadonlyArray<typeof a>,
  scope: Ended["scope"] = "Session",
  sessions = [aSession],
) {
  const step = yield* Installed.entry(LogoutSteps, "backchannel")

  return yield* step({
    account: ada.id,
    scope,
    left: clients.map((client) => ({ client, sessions })),
  })
})

const received = Effect.gen(function* () {
  const { received: all } = yield* Receiver.Receiver

  return yield* Ref.get(all)
})

const reset = Effect.gen(function* () {
  const { received: all, statuses } = yield* Receiver.Receiver
  yield* Ref.set(all, [])
  yield* Ref.set(statuses, 200)
})

const { soon } = Time

const tokenIn = (body: string): string => new URLSearchParams(body).get("logout_token") ?? ""

layer(Live)("apps told server to server", (it) => {
  it.effect("each get a signed token that says which session ended", () =>
    Effect.gen(function* () {
      yield* reset
      yield* TestClock.setTime(1_000_000)
      const frames = yield* ended([a, clientWith(), told("odd", 1), b])
      yield* soon
      const all = yield* received
      const post = Option.getOrThrow(
        Option.fromUndefinedOr(all.find(({ url }) => url === "https://a.example/out")),
      )
      const { claims, protectedHeader } = yield* Jwt.decodeUnverified(tokenIn(post.body))
      const { jti, ...rest } = claims

      assert.deepStrictEqual(frames, [])
      assert.sameMembers(
        all.map(({ url }) => url),
        ["https://a.example/out", "https://b.example/out"],
      )
      assert.deepInclude(protectedHeader, { typ: "logout+jwt", alg: "ES256" })
      assert.isString(jti)
      assert.deepStrictEqual(rest, {
        iss: issuer,
        aud: "a",
        sub: "ada",
        sid: aSession,
        iat: 1000,
        exp: 1120,
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      })
    }),
  )

  it.effect("are told once when everything ended, but for one that needs the session", () =>
    Effect.gen(function* () {
      yield* reset
      const strict = clientWith({
        id: ClientId.make("b"),
        metadata: {
          backchannel_logout_uri: "https://b.example/out",
          backchannel_logout_session_required: true,
        },
      })
      yield* ended([a, strict], "Account", [aSession, later])
      yield* soon
      const all = yield* received
      const claims = yield* Effect.forEach(all, ({ body }) =>
        Effect.map(Jwt.decodeUnverified(tokenIn(body)), (token) => token.claims),
      )

      assert.sameDeepMembers(
        claims.map(({ aud, sid, sub }) => ({ aud, sid, sub })),
        [
          { aud: "a", sid: undefined, sub: "ada" },
          { aud: "b", sid: aSession, sub: "ada" },
          { aud: "b", sid: later, sub: "ada" },
        ],
      )
    }),
  )

  it.effect("are told again when they did not take it", () =>
    Effect.gen(function* () {
      yield* reset
      const { statuses } = yield* Receiver.Receiver
      yield* Ref.set(statuses, 500)
      yield* ended([a])
      yield* soon
      yield* Ref.set(statuses, 200)
      yield* Time.passed(2)
      const first = (yield* received).length
      yield* Time.passed(10)

      assert.strictEqual(first, 2)
      assert.strictEqual((yield* received).length, 2)
    }),
  )

  it.effect("are not told when they are gone by then", () =>
    Effect.gen(function* () {
      yield* reset
      const records = yield* Records
      yield* ended([told("gone", "https://gone.example/out")])
      yield* soon

      assert.deepStrictEqual(yield* received, [])
      assert.deepStrictEqual(yield* records.tagged("logout-outbox", "pending"), [])
    }),
  )

  it.effect("are not called told while that cannot be remembered", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(Failing.during("insert logout-outbox", ended([a])))

      assert.strictEqual(error._tag, "LogoutStepFailed")
    }),
  )

  it.effect("are so as it is announced", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* Installed.announced("backchannel_logout"), {
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
      })
    }),
  )
})
