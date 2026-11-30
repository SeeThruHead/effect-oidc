import { assert, describe, layer } from "@effect/vitest"
import { Effect } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor, type Reply } from "../support/Browser.ts"
import {
  authorizeUrl,
  claimsOf,
  codeIn,
  exchange,
  interactionOf,
  signIn,
  sourceOf,
  tokens,
  tokensIn,
} from "../support/Flow.ts"
import { callback, issuer } from "../support/Provider.ts"

const errorIn = (reply: Reply) => reply.location.searchParams.get("error")

const isSignInPage = (reply: Reply): boolean =>
  reply.status === 303 && reply.location.pathname.startsWith("/interaction/")

layer(siteLayer())("authorization", (it) => {
  describe("a first visit", () => {
    it.effect("signs the person in and returns a code, the state and the issuer", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada)

        assert.strictEqual(`${reply.location.origin}${reply.location.pathname}`, callback)
        assert.match(codeIn(reply), /^[A-Za-z0-9_-]{43}$/)
        assert.strictEqual(reply.location.searchParams.get("state"), "the-state")
        assert.strictEqual(reply.location.searchParams.get("iss"), issuer)
      }),
    )

    it.effect("keeps the person signed in for the next app", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const reply = yield* ada.get(authorizeUrl())

        assert.notStrictEqual(codeIn(reply), "")
      }),
    )

    it.effect("accepts the request as a form post", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const query = new URL(authorizeUrl(), issuer).searchParams
        const reply = yield* ada.post("/authorize", Object.fromEntries(query.entries()))

        assert.isTrue(isSignInPage(reply))
      }),
    )

    it.effect("ignores a cookie that is not a session", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get(authorizeUrl())
        const again = yield* ada.send(authorizeUrl(), {
          headers: { cookie: "__Host-oidc-session=nonsense" },
        })

        assert.isTrue(isSignInPage(reply))
        assert.isTrue(isSignInPage(again))
      }),
    )

    it.effect("leaves the state out when none was sent", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { state: undefined })

        assert.isFalse(reply.location.searchParams.has("state"))
      }),
    )

    it.effect("keeps the query of a registered redirect URI", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { redirect_uri: `${callback}?kept=1` })

        assert.strictEqual(reply.location.searchParams.get("kept"), "1")
        assert.notStrictEqual(codeIn(reply), "")
      }),
    )

    it.effect("asks again once the session has run out", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* TestClock.adjust("15 days")
        const reply = yield* ada.get(authorizeUrl())

        assert.isTrue(isSignInPage(reply))
      }),
    )
  })

  describe("a request that names no known client and redirect URI", () => {
    it.effect.each([
      ["no client", { client_id: undefined }],
      ["an unknown client", { client_id: "nobody" }],
      ["an impossible client", { client_id: "not valid" }],
      ["no redirect URI", { redirect_uri: undefined }],
      ["another redirect URI", { redirect_uri: `${callback}/other` }],
      ["a redirect URI with an added query", { redirect_uri: `${callback}?added=1` }],
      ["a script redirect URI", { redirect_uri: "javascript:alert(1)" }],
    ] as const)(
      "with %s shows an error and redirects nowhere",
      Effect.fn(function* ([, changes]) {
        const ada = yield* visitor
        const reply = yield* ada.get(authorizeUrl(changes))

        assert.strictEqual(reply.status, 400)
        assert.isNull(reply.headers.get("location"))
        assert.include(reply.body, "invalid_request")
      }),
    )

    it.effect("with a repeated parameter shows an error", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get(`${authorizeUrl()}&client_id=web`)

        assert.strictEqual(reply.status, 400)
        assert.include(reply.body, "repeated parameter: client_id")
      }),
    )
  })

  describe("a request that is wrong", () => {
    it.effect.each([
      ["no response type", { response_type: undefined }, "invalid_request"],
      ["an unknown response type", { response_type: "magic" }, "unsupported_response_type"],
      ["a client without the response type", { client_id: "limited" }, "unauthorized_client"],
      ["an unknown response mode", { response_mode: "smoke" }, "invalid_request"],
      ["a request object", { request: "a.b.c" }, "invalid_request_object"],
      ["a request URI", { request_uri: "urn:x" }, "invalid_request_uri"],
      ["a registration", { registration: "{}" }, "registration_not_supported"],
      ["an unknown prompt", { prompt: "dance" }, "invalid_request"],
      ["prompt=none with another prompt", { prompt: "none login" }, "invalid_request"],
      ["a negative max_age", { max_age: "-1" }, "invalid_request"],
      ["claims that are not JSON", { claims: "{" }, "invalid_request"],
      ["a plain challenge", { code_challenge: "a".repeat(43) }, "invalid_request"],
      [
        "the plain method",
        { code_challenge: "a".repeat(43), code_challenge_method: "plain" },
        "invalid_request",
      ],
      ["a method without a challenge", { code_challenge_method: "S256" }, "invalid_request"],
      ["no challenge where one is required", { client_id: "strict" }, "invalid_request"],
      ["a hint nobody signed", { id_token_hint: "a.b.c" }, "invalid_request"],
    ] as const)(
      "with %s is sent back as an error",
      Effect.fn(function* ([, changes, code]) {
        const ada = yield* visitor
        const reply = yield* ada.get(authorizeUrl(changes))

        assert.strictEqual(errorIn(reply), code)
        assert.strictEqual(reply.location.searchParams.get("state"), "the-state")
        assert.strictEqual(reply.location.searchParams.get("iss"), issuer)
      }),
    )

    it.effect("ignores parameters and scopes it does not know", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { scope: "openid made-up", extra: "foobar" })
        const answered = yield* exchange(ada, codeIn(reply))
        const { scope } = yield* tokensIn(answered.json)

        assert.strictEqual(scope, "openid")
      }),
    )
  })

  describe("response modes", () => {
    it.effect("fragment puts the answer behind a hash", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { response_mode: "fragment" })

        assert.match(reply.location.hash, /^#code=/)
      }),
    )

    it.effect("form_post submits a page whose only script its policy allows", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { response_mode: "form_post", state: `"><b>` })
        const script = /<script>(.*)<\/script>/.exec(reply.body)?.[1] ?? ""
        const source = yield* sourceOf(script)

        assert.strictEqual(reply.status, 200)
        assert.include(reply.body, `action="${callback}"`)
        assert.include(reply.body, `name="state" value="&#34;&#62;&#60;b&#62;"`)
        assert.include(reply.headers.get("content-security-policy") ?? "", source)
      }),
    )
  })

  describe("prompt and max_age", () => {
    it.effect("prompt=none fails when nobody is signed in", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get(authorizeUrl({ prompt: "none" }))

        assert.strictEqual(errorIn(reply), "login_required")
      }),
    )

    it.effect("prompt=none fails when consent is missing", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const reply = yield* ada.get(authorizeUrl({ prompt: "none", client_id: "other" }))

        assert.strictEqual(errorIn(reply), "consent_required")
      }),
    )

    it.effect("prompt=none answers silently for someone signed in", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const reply = yield* ada.get(authorizeUrl({ prompt: "none" }))

        assert.notStrictEqual(codeIn(reply), "")
      }),
    )

    it.effect("prompt=login signs in again with a later time and a new session", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const before = yield* ada.cookies
        yield* TestClock.adjust("1 minute")
        const reply = yield* signIn(ada, { prompt: "login" })
        const after = yield* ada.cookies

        assert.notStrictEqual(codeIn(reply), "")
        assert.notStrictEqual(before["__Host-oidc-session"], after["__Host-oidc-session"])
        assert.strictEqual(before["__Host-oidc-browser"], after["__Host-oidc-browser"])
      }),
    )

    it.effect("says it is a second sign-in, and whose, only when it is", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const first = yield* ada.get(authorizeUrl({ prompt: "login" }))
        const firstPage = yield* ada.get(interactionOf(first))
        yield* signIn(ada)
        const second = yield* ada.get(authorizeUrl({ prompt: "login" }))
        const secondPage = yield* ada.get(interactionOf(second))

        assert.notInclude(firstPage.body, "again")
        assert.include(secondPage.body, "Please sign in again")
        assert.include(secondPage.body, "You are signed in as ada")
      }),
    )

    it.effect("prompt=select_account offers the current account", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const asked = yield* ada.get(authorizeUrl({ prompt: "select_account" }))
        const page = yield* ada.get(interactionOf(asked))
        const reply = yield* ada.post(`${interactionOf(asked)}/keep`, {})

        assert.include(page.body, "Continue as ada")
        assert.notStrictEqual(codeIn(reply), "")
      }),
    )

    it.effect("prompt=select_account lets another account sign in", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        const reply = yield* signIn(ada, { prompt: "select_account" }, "grace")
        const answered = yield* exchange(ada, codeIn(reply))
        const { id_token } = yield* tokensIn(answered.json)
        const claims = yield* claimsOf(id_token)

        assert.strictEqual(claims["sub"], "grace")
      }),
    )

    it.effect("max_age asks again once the sign-in is older, and not before", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* TestClock.adjust("1 minute")
        const recent = yield* ada.get(authorizeUrl({ max_age: "60" }))
        const old = yield* ada.get(authorizeUrl({ max_age: "59" }))

        assert.notStrictEqual(codeIn(recent), "")
        assert.isTrue(isSignInPage(old))
      }),
    )

    it.effect("the stricter counts of max_age and the client's default_max_age", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        yield* signIn(ada)
        yield* TestClock.adjust("30 seconds")
        const careful = { client_id: "careful" }
        const inTime = yield* ada.get(authorizeUrl(careful))
        const asked = yield* ada.get(authorizeUrl({ ...careful, max_age: "10" }))
        yield* TestClock.adjust("1 second")
        const late = yield* ada.get(authorizeUrl(careful))
        const lenient = yield* ada.get(authorizeUrl({ ...careful, max_age: "600" }))

        assert.notStrictEqual(codeIn(inTime), "")
        assert.isTrue([asked, late, lenient].every(isSignInPage))
      }),
    )

    it.effect("max_age=0 is satisfied by the sign-in it asked for", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, { max_age: "0" })

        assert.notStrictEqual(codeIn(reply), "")
      }),
    )
  })

  describe("id_token_hint", () => {
    it.effect("goes ahead for the person it names", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { id_token } = yield* tokens(ada)
        const reply = yield* ada.get(authorizeUrl({ prompt: "none", id_token_hint: id_token }))

        assert.notStrictEqual(codeIn(reply), "")
      }),
    )

    it.effect("asks for the person it names when somebody else is signed in", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const grace = yield* visitor
        const { id_token } = yield* tokens(ada)
        yield* signIn(grace, {}, "grace")
        const silent = yield* grace.get(authorizeUrl({ prompt: "none", id_token_hint: id_token }))
        const asked = yield* signIn(grace, { id_token_hint: id_token }, "grace")

        assert.strictEqual(errorIn(silent), "login_required")
        assert.strictEqual(errorIn(asked), "login_required")
      }),
    )
  })
})

layer(siteLayer({ sharedSession: false }))("without a shared session", (it) => {
  it.effect("every authorization asks for a sign-in", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const first = yield* signIn(ada)
      const second = yield* ada.get(authorizeUrl())

      assert.notStrictEqual(codeIn(first), "")
      assert.isTrue(isSignInPage(second))
    }),
  )
})
