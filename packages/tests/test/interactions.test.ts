import { assert, describe, layer } from "@effect/vitest"
import { Effect } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  basic,
  codeIn,
  exchange,
  interactionOf,
  signIn,
  tokensIn,
} from "../support/Flow.ts"
import { otherSecret } from "../support/Provider.ts"

const other = { client_id: "other", scope: "openid email profile" }

layer(siteLayer())("interactions", (it) => {
  describe("the sign-in page", () => {
    it.effect("names the app, escaped, and fills in the login hint", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const asked = yield* ada.get(authorizeUrl({ login_hint: `ada"` }))
        const page = yield* ada.get(interactionOf(asked))

        assert.include(page.body, "The &#60;web&#62; app")
        assert.include(page.body, `value="ada&#34;"`)
        assert.include(page.headers.get("content-security-policy") ?? "", "frame-ancestors 'none'")
      }),
    )

    it.effect("says so when the password is wrong, and the next try still works", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        const wrong = yield* ada.post(`${path}/sign-in`, { username: "ada", password: "wrong" })
        const right = yield* ada.post(`${path}/sign-in`, { username: "ada", password: "right" })

        assert.strictEqual(wrong.status, 401)
        assert.include(wrong.body, `role="alert"`)
        assert.notStrictEqual(codeIn(right), "")
      }),
    )

    it.effect("shows a plain error when the password check itself fails", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        const reply = yield* ada.post(`${path}/sign-in`, { username: "ada", password: "broken" })

        assert.strictEqual(reply.status, 500)
        assert.notInclude(reply.body, "broken")
      }),
    )

    it.effect("declining goes back to the app as access_denied", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        const reply = yield* ada.post(`${path}/deny`, {})
        const again = yield* ada.get(path)

        assert.strictEqual(reply.location.searchParams.get("error"), "access_denied")
        assert.strictEqual(again.status, 410)
      }),
    )
  })

  describe("consent", () => {
    it.effect("asks for the scopes, keeps the accepted ones, and remembers them", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const asked = yield* signIn(ada, other)
        const page = yield* ada.get(interactionOf(asked))
        const reply = yield* ada.send(`${interactionOf(asked)}/consent`, {
          method: "POST",
          body: new URLSearchParams([
            ["scope", "openid"],
            ["scope", "email"],
            ["scope", "phone"],
            ["scope", "not a scope"],
          ]),
        })
        const answered = yield* exchange(ada, codeIn(reply), {}, basic("other", otherSecret))
        const { scope } = yield* tokensIn(answered.json)
        const sameAgain = yield* ada.get(authorizeUrl({ ...other, scope: "openid email" }))
        const more = yield* ada.get(authorizeUrl(other))

        assert.include(page.body, `value="profile"`)
        assert.strictEqual(scope, "openid email")
        assert.notStrictEqual(codeIn(sameAgain), "")
        assert.match(more.location.pathname, /^\/interaction\//)
      }),
    )

    it.effect("is asked again after a year", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const asked = yield* signIn(ada, { ...other, scope: "openid" }, "grace")
        yield* ada.post(`${interactionOf(asked)}/consent`, { scope: "openid" })
        yield* TestClock.adjust("366 days")
        const again = yield* signIn(ada, { ...other, scope: "openid" }, "grace")

        assert.match(again.location.pathname, /^\/interaction\//)
      }),
    )

    it.effect("given by one account never counts for another", () =>
      Effect.gen(function* () {
        const shared = yield* visitor
        const asked = yield* signIn(shared, other)
        yield* signIn(shared, { prompt: "login" }, "grace")
        const reply = yield* shared.post(`${interactionOf(asked)}/consent`, { scope: "openid" })

        assert.strictEqual(reply.status, 410)
      }),
    )
  })

  describe("an interaction", () => {
    it.effect("belongs to the browser that started it", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const mallory = yield* visitor
        const stranger = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        yield* mallory.get(authorizeUrl())
        const replies = yield* Effect.all([
          mallory.get(path),
          mallory.post(`${path}/sign-in`, { username: "ada", password: "right" }),
          mallory.post(`${path}/deny`, {}),
          stranger.get(path),
        ])

        replies.map((reply) => assert.strictEqual(reply.status, 410))
      }),
    )

    it.effect("can be answered once", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        const attempt = ada.post(`${path}/sign-in`, { username: "ada", password: "right" })
        const replies = yield* Effect.all([attempt, attempt], { concurrency: 2 })
        const statuses = replies.map(({ status }) => status)

        assert.sameMembers(statuses, [303, 410])
      }),
    )

    it.effect("runs out", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        yield* TestClock.adjust("1 hour")
        const reply = yield* ada.get(path)

        assert.strictEqual(reply.status, 410)
      }),
    )

    it.effect("takes only the answer it asked for", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const path = interactionOf(yield* ada.get(authorizeUrl()))
        const consent = yield* ada.post(`${path}/consent`, { scope: "openid" })
        const keep = yield* ada.post(`${path}/keep`, {})
        const unknown = yield* ada.get(`/interaction/${"a".repeat(43)}`)

        assert.strictEqual(consent.status, 410)
        assert.strictEqual(keep.status, 410)
        assert.strictEqual(unknown.status, 410)
      }),
    )

    it.effect("cannot keep an account that has signed out", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const path = interactionOf(yield* ada.get(authorizeUrl({ prompt: "select_account" })))
        yield* ada.forget("__Host-oidc-session")
        const reply = yield* ada.post(`${path}/keep`, {})

        assert.strictEqual(reply.status, 410)
      }),
    )
  })
})
