import { assert, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, Schema } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor, type Visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  bearer,
  claimsOf,
  codeIn,
  exchange,
  interactionOf,
  offline,
  refresh,
  signIn,
  tokensIn,
  web,
} from "../support/Flow.ts"

const Expiring = Schema.Struct({ expires_in: Schema.Int })

const decodeExpiring = Schema.decodeUnknownEffect(Expiring)

const lifetimes = { session: Duration.hours(2), refreshToken: Duration.hours(2) }

const almostOver = TestClock.adjust("7170 seconds")

const isActive = Effect.fnUntraced(function* (person: Visitor, token: string) {
  const reply = yield* person.post("/introspect", { token }, web)

  return reply.json
})

const userInfo = Effect.fnUntraced(function* (person: Visitor, token: string) {
  const reply = yield* person.get("/userinfo", bearer(token))

  return reply.status
})

layer(siteLayer({ lifetimes }))(
  "a session that lasts two hours, 30 seconds before its end",
  (it) => {
    it.effect("ends when it would have, however much it was used", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* almostOver
        const used = yield* ada.get(authorizeUrl({ prompt: "none" }))
        yield* TestClock.adjust("30 seconds")
        const over = yield* ada.get(authorizeUrl({ prompt: "none" }))

        assert.notStrictEqual(codeIn(used), "")
        assert.strictEqual(over.location.searchParams.get("error"), "login_required")
      }),
    )

    it.effect("gives no token that outlives it", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* almostOver
        const asked = yield* ada.get(authorizeUrl({ scope: "openid email" }))
        const answered = yield* exchange(ada, codeIn(asked))
        const { access_token, id_token } = yield* tokensIn(answered.json)
        const { expires_in } = yield* decodeExpiring(answered.json)
        const claims = yield* claimsOf(id_token)
        const now = yield* DateTime.now
        const end = Math.floor(DateTime.toEpochMillis(now) / 1000) + 30
        const before = yield* userInfo(ada, access_token)
        const described = yield* isActive(ada, access_token)
        yield* TestClock.adjust("30 seconds")
        const after = yield* userInfo(ada, access_token)
        const gone = yield* isActive(ada, access_token)

        assert.strictEqual(expires_in, 30)
        assert.strictEqual(claims["exp"], end)
        assert.deepInclude(described, { active: true, exp: end })
        assert.deepStrictEqual([before, after], [200, 401])
        assert.deepStrictEqual(gone, { active: false })
      }),
    )

    it.effect("gives no token for a code that is used after it", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* almostOver
        const asked = yield* ada.get(authorizeUrl())
        yield* TestClock.adjust("30 seconds")
        const answered = yield* exchange(ada, codeIn(asked))

        assert.strictEqual(answered.status, 400)
        assert.deepInclude(answered.json, { error: "invalid_grant" })
      }),
    )

    it.effect("leaves what was given offline its own limit, which use does not move", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* TestClock.adjust("1 hour")
        const asked = yield* ada.get(authorizeUrl(offline))
        const agreed = yield* ada.send(`${interactionOf(asked)}/consent`, {
          method: "POST",
          body: new URLSearchParams([
            ["scope", "openid"],
            ["scope", "offline_access"],
          ]),
        })
        const answered = yield* exchange(ada, codeIn(agreed))
        const { refresh_token = "" } = yield* tokensIn(answered.json)
        yield* TestClock.adjust("90 minutes")
        const renewed = yield* refresh(ada, refresh_token)
        const next = yield* tokensIn(renewed.json)
        const { expires_in } = yield* decodeExpiring(renewed.json)
        yield* TestClock.adjust("30 minutes")
        const over = yield* refresh(ada, next.refresh_token ?? "")

        assert.strictEqual(expires_in, 3600)
        assert.strictEqual(over.status, 400)
      }),
    )
  },
)
