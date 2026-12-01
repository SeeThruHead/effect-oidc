import { assert, describe, layer } from "@effect/vitest"
import { Effect, Ref, Schedule } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor, type Reply, type Visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  basic,
  bearer,
  claimsOf,
  codeIn,
  consented,
  exchange,
  interactionOf,
  passTime,
  signIn,
  sourceOf,
  tokens,
  tokensIn,
} from "../support/Flow.ts"
import { issuer, otherSecret, signedOut } from "../support/Provider.ts"
import { Receiver } from "@effect-oidc/provider/testing/Receiver"

const endSession = (parameters: Readonly<Record<string, string>>): string =>
  `/end-session?${new URLSearchParams(parameters).toString()}`

const hintFor = Effect.fnUntraced(function* (person: Visitor) {
  const { id_token = "" } = yield* tokens(person)

  return id_token
})

const isSignedIn = Effect.fnUntraced(function* (person: Visitor) {
  const reply = yield* person.get(authorizeUrl({ prompt: "none" }))

  return codeIn(reply) !== ""
})

const useOtherApp = Effect.fnUntraced(function* (person: Visitor) {
  const other = { client_id: "other", scope: "openid" }
  const asked = yield* person.get(authorizeUrl(other))
  const reply =
    codeIn(asked) === ""
      ? yield* person.post(`${interactionOf(asked)}/consent`, { scope: "openid" })
      : asked
  const answered = yield* exchange(person, codeIn(reply), {}, basic("other", otherSecret))

  return yield* tokensIn(answered.json)
})

const isConfirmation = (reply: Reply): boolean => reply.location.pathname.startsWith("/logout/")

const received = Effect.fnUntraced(function* (host: string) {
  const receiver = yield* Receiver
  const all = yield* Ref.get(receiver.received)

  return all.filter(({ url }) => new URL(url).host === host)
})

const logoutClaims = (body: string) => claimsOf(new URLSearchParams(body).get("logout_token") ?? "")

const told = Effect.fnUntraced(function* (hint: string) {
  const { sid } = yield* claimsOf(hint)
  const sent = yield* received("web.example")
  const claims = yield* Effect.forEach(sent, ({ body }) => logoutClaims(body))

  return claims.filter((each) => each["sid"] === sid).length
})

const toldTimes = (hint: string, times: number) =>
  told(hint).pipe(
    Effect.repeat({ until: (count) => count >= times, schedule: Schedule.spaced("2 millis") }),
    Effect.timeout("5 seconds"),
    TestClock.withLive,
  )

const moment = TestClock.withLive(Effect.sleep("20 millis"))

layer(siteLayer())("logout", (it) => {
  describe("started by an app", () => {
    it.effect("signs out and returns to the app with its state", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const id_token_hint = yield* hintFor(ada)
        const reply = yield* ada.get(
          endSession({ id_token_hint, post_logout_redirect_uri: signedOut, state: "a&b" }),
        )
        const cookies = yield* ada.cookies
        const still = yield* isSignedIn(ada)

        assert.strictEqual(reply.location.href, `${signedOut}?state=a%26b`)
        assert.notProperty(cookies, "__Host-oidc-session")
        assert.notProperty(cookies, "__Host-oidc-state")
        assert.isFalse(still)
      }),
    )

    it.effect("keeps the query of the registered URI", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const id_token_hint = yield* hintFor(ada)
        const reply = yield* ada.post("/end-session", {
          id_token_hint,
          post_logout_redirect_uri: `${signedOut}?kept=1`,
          state: "s",
        })

        assert.strictEqual(reply.location.search, "?kept=1&state=s")
      }),
    )

    it.effect("shows a page when there is nowhere to return to", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const id_token_hint = yield* hintFor(ada)
        const reply = yield* ada.get(endSession({ id_token_hint }))

        assert.include(reply.body, "You are signed out")
        assert.notInclude(reply.body, "<script>")
      }),
    )

    it.effect("ends the session's tokens, and leaves offline ones working", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const offline = yield* consented(ada)
        const online = yield* tokens(ada)
        yield* ada.get(endSession({ id_token_hint: online.id_token ?? "" }))
        const ended = yield* ada.get("/userinfo", bearer(online.access_token))
        const kept = yield* ada.get("/userinfo", bearer(offline.access_token))

        assert.strictEqual(ended.status, 401)
        assert.strictEqual(kept.status, 200)
      }),
    )

    it.effect("just returns when nobody is signed in", () =>
      Effect.gen(function* () {
        const nobody = yield* visitor
        const reply = yield* nobody.get(
          endSession({ client_id: "web", post_logout_redirect_uri: signedOut }),
        )

        assert.strictEqual(reply.location.href, signedOut)
      }),
    )

    it.effect.each([
      ["an unregistered URI", { post_logout_redirect_uri: "https://evil.example" }],
      ["an added query", { post_logout_redirect_uri: `${signedOut}?added=1` }],
      ["a hint nobody signed", { id_token_hint: "a.b.c" }],
      ["an unknown client", { client_id: "nobody", id_token_hint: "" }],
      ["another client than the hint's", { client_id: "other" }],
    ] as const)(
      "with %s shows an error and signs nobody out",
      Effect.fn(function* ([, changes]) {
        const ada = yield* visitor
        const id_token_hint = yield* hintFor(ada)
        const reply = yield* ada.get(endSession({ id_token_hint, ...changes }))
        const still = yield* isSignedIn(ada)

        assert.strictEqual(reply.status, 400)
        assert.isNull(reply.headers.get("location"))
        assert.isTrue(still)
      }),
    )

    it.effect("never returns to an app without that setting", () =>
      Effect.gen(function* () {
        const nobody = yield* visitor
        const reply = yield* nobody.get(
          endSession({ client_id: "strict", post_logout_redirect_uri: signedOut }),
        )

        assert.strictEqual(reply.status, 400)
      }),
    )

    it.effect("repeated parameters are refused", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get("/end-session?state=a&state=b")

        assert.strictEqual(reply.status, 400)
      }),
    )
  })

  describe("that no hint vouches for", () => {
    it.effect("asks the person first, then signs out", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const asked = yield* ada.get(
          endSession({ client_id: "web", post_logout_redirect_uri: signedOut }),
        )
        const page = yield* ada.get(asked.location.pathname)
        const before = yield* isSignedIn(ada)
        const reply = yield* ada.post(asked.location.pathname, {})
        const after = yield* isSignedIn(ada)

        assert.isTrue(isConfirmation(asked))
        assert.include(page.body, "Sign out?")
        assert.strictEqual(reply.location.href, signedOut)
        assert.deepStrictEqual([before, after], [true, false])
      }),
    )

    it.effect("refuses a return address with no app behind it", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const asked = yield* ada.get(
          endSession({ post_logout_redirect_uri: "https://evil.example" }),
        )
        const still = yield* isSignedIn(ada)

        assert.strictEqual(asked.status, 400)
        assert.include(asked.body, "id_token_hint is required")
        assert.isTrue(still)
      }),
    )

    it.effect("asks when the hint is for an earlier session", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const id_token_hint = yield* hintFor(ada)
        yield* signIn(ada, { prompt: "login" })
        const reply = yield* ada.get(endSession({ id_token_hint }))

        assert.isTrue(isConfirmation(reply))
      }),
    )

    it.effect("asks with a new browser cookie when that one was lost", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* ada.forget("__Host-oidc-browser")
        const asked = yield* ada.get("/end-session")
        const reply = yield* ada.post(asked.location.pathname, {})

        assert.include(reply.body, "You are signed out")
      }),
    )

    it.effect("only the browser that was asked can answer, once, and within the hour", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const mallory = yield* visitor
        const stranger = yield* visitor
        yield* signIn(ada)
        yield* signIn(mallory, {}, "grace")
        const { pathname } = (yield* ada.get("/end-session")).location
        const late = (yield* ada.get("/end-session")).location.pathname
        const others = yield* Effect.all([mallory.post(pathname, {}), stranger.post(pathname, {})])
        const first = yield* ada.post(pathname, {})
        const second = yield* ada.post(pathname, {})
        yield* TestClock.adjust("1 hour")
        const expired = yield* ada.post(late, {})

        others.map((reply) => assert.strictEqual(reply.status, 410))
        assert.strictEqual(first.status, 200)
        assert.strictEqual(second.status, 410)
        assert.strictEqual(expired.status, 410)
      }),
    )

    it.effect("answers twice in two tabs", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const one = (yield* ada.get("/end-session")).location.pathname
        const two = (yield* ada.get("/end-session")).location.pathname
        yield* ada.post(one, {})
        const reply = yield* ada.post(two, {})

        assert.include(reply.body, "You are signed out")
      }),
    )
  })

  describe("of every app in the session", () => {
    it.effect("tells each app through the back channel, with a token about its session", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const { id_token } = yield* useOtherApp(ada)
        const own = yield* claimsOf(id_token)
        const hint = yield* hintFor(ada)
        yield* ada.get(endSession({ id_token_hint: hint }))
        yield* passTime(1)
        const sent = yield* received("other.example")
        const claims = yield* logoutClaims(sent.at(-1)?.body ?? "")

        assert.include(claims, { iss: issuer, aud: "other", sub: "ada", sid: own["sid"] })
        assert.deepStrictEqual(claims["events"], {
          "http://schemas.openid.net/event/backchannel-logout": {},
        })
        assert.notProperty(claims, "nonce")
      }),
    )

    it.effect("loads each app's front channel in a frame its policy allows, then returns", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* useOtherApp(ada)
        const hint = yield* hintFor(ada)
        const reply = yield* ada.get(
          endSession({ id_token_hint: hint, post_logout_redirect_uri: signedOut }),
        )
        const frame = /<iframe src="([^"]*)"/.exec(reply.body)?.[1] ?? ""
        const script = /<script>(.*)<\/script>/.exec(reply.body)?.[1] ?? ""
        const source = yield* sourceOf(script)
        const policy = reply.headers.get("content-security-policy") ?? ""

        assert.match(frame, /^https:\/\/other\.example\/frontchannel\?a=1&#38;iss=.*&#38;sid=/)
        assert.include(policy, "frame-src https://other.example;")
        assert.include(policy, source)
        assert.include(reply.body, `id="continue" href="${signedOut}"`)
      }),
    )

    it.effect("tries a back channel again until it answers", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { statuses } = yield* Receiver
        yield* Ref.set(statuses, 503)
        const hint = yield* hintFor(ada)
        yield* ada.get(endSession({ id_token_hint: hint }))
        const failed = yield* toldTimes(hint, 1)
        yield* moment
        yield* Ref.set(statuses, 200)
        yield* passTime(2)
        const delivered = yield* toldTimes(hint, 2)
        yield* moment
        yield* passTime(5)
        const later = yield* told(hint)

        assert.deepStrictEqual([failed, delivered, later], [1, 2, 2])
      }),
    )

    it.effect("gives up on a back channel that never answers", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { statuses } = yield* Receiver
        yield* Ref.set(statuses, 503)
        const hint = yield* hintFor(ada)
        yield* ada.get(endSession({ id_token_hint: hint }))
        yield* toldTimes(hint, 1)
        yield* moment
        yield* passTime(90)
        const tried = yield* told(hint)
        yield* Ref.set(statuses, 200)
        yield* passTime(70)
        const after = yield* told(hint)

        assert.deepStrictEqual([tried, after], [8, 8])
      }),
    )
  })
})
