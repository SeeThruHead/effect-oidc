import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { HttpServerResponse } from "effect/http"
import { Reply, SessionChange, answer, type Answer } from "../endpoint/Endpoint.ts"
import { BrowserToken, InteractionId, SessionToken } from "../identifier/Ids.ts"
import * as Scripts from "../internal/Scripts.ts"
import { aSession } from "../testing/Samples.ts"
import * as BrowserCookies from "./BrowserCookies.ts"
import * as Html from "./Html.ts"
import * as Replies from "./Replies.ts"

const pages: Replies.Pages = {
  interactionUrl: (id) => `/interaction/${id}`,
  logoutUrl: (id) => `/logout/${id}`,
  loggedOutPage: ({ frames, next }) => `out ${frames.join()} ${next ?? "nowhere"}`,
  errorPage: ({ code, description }) => `error ${code} ${description}`,
}

const interaction = InteractionId.make("i".repeat(43))

const seen = Effect.fnUntraced(function* (reply: Reply) {
  const response = HttpServerResponse.toWeb(Replies.responseTo(reply, pages))
  const body = yield* Effect.promise(() => response.text())

  return { status: response.status, headers: response.headers, body }
})

const NEVER = "no-store"

type Expected = {
  readonly status: number
  readonly body?: string
  readonly type?: string
  readonly location?: string
  readonly caching?: string
}

const cases: ReadonlyArray<readonly [Reply, Expected]> = [
  [
    Reply.cases.Document.make({ body: { a: 1 }, caching: "Never" }),
    { status: 200, body: '{"a":1}', type: "application/json" },
  ],
  [
    Reply.cases.Document.make({ body: [], caching: "Public" }),
    { status: 200, body: "[]", caching: "public, max-age=300" },
  ],
  [
    Reply.cases.Signed.make({ token: "a.b.c" }),
    { status: 200, body: "a.b.c", type: "application/jwt" },
  ],
  [Reply.cases.Created.make({ body: { a: 1 } }), { status: 201, body: '{"a":1}' }],
  [Reply.cases.Empty.make({}), { status: 200, body: "" }],
  [Reply.cases.Deleted.make({}), { status: 204, body: "" }],
  [
    Reply.cases.Redirect.make({ location: "https://a.example/?b" }),
    { status: 303, location: "https://a.example/?b" },
  ],
  [
    Reply.cases.Interact.make({ interaction }),
    { status: 303, location: `/interaction/${interaction}` },
  ],
  [
    Reply.cases.ConfirmLogout.make({ interaction }),
    { status: 303, location: `/logout/${interaction}` },
  ],
  [
    Reply.cases.LoggedOut.make({ frames: ["https://a.example/f"], next: "https://b.example" }),
    {
      status: 200,
      body: "out https://a.example/f https://b.example",
      type: "text/html; charset=utf-8",
    },
  ],
  [Reply.cases.LoggedOut.make({ frames: [] }), { status: 200, body: "out  nowhere" }],
  [
    Reply.cases.Refused.make({ code: "invalid_request", description: "why" }),
    { status: 400, body: "error invalid_request why", type: "text/html; charset=utf-8" },
  ],
]

describe("a reply", () => {
  it.effect.each(cases)(
    "%o is written as it should be",
    Effect.fn(function* ([reply, expected]) {
      const { body, headers, status } = yield* seen(reply)

      assert.strictEqual(status, expected.status)
      assert.strictEqual(headers.get("cache-control"), expected.caching ?? NEVER)
      if (expected.body !== undefined) assert.strictEqual(body, expected.body)
      if (expected.location !== undefined)
        assert.strictEqual(headers.get("location"), expected.location)
      if (expected.type !== undefined)
        assert.include(headers.get("content-type") ?? "", expected.type)
    }),
  )

  it.effect("that is posted by a page escapes what it says, and may run only that", () =>
    Effect.gen(function* () {
      const { body, headers } = yield* seen(
        Reply.cases.AutoSubmit.make({
          action: 'https://a.example/?"x',
          fields: { "a<": "b>&'" },
        }),
      )
      const policy = headers.get("content-security-policy") ?? ""

      assert.include(body, 'action="https://a.example/?&#34;x"')
      assert.include(body, 'name="a&#60;" value="b&#62;&#38;&#39;"')
      assert.include(body, Scripts.submit.code)
      assert.include(policy, `script-src ${Scripts.submit.source}`)
      assert.include(policy, "frame-src 'none'")
      assert.include(policy, "form-action 'self' https:;")
    }),
  )

  it("that leads to an app may send its form on by that app's own scheme", () => {
    assert.strictEqual(Replies.formsTo("https://a.example/cb"), "'self' https:")
    assert.strictEqual(Replies.formsTo("http://127.0.0.1:1/cb"), "'self' https: http:")
    assert.strictEqual(Replies.formsTo("com.example.app:/cb"), "'self' https: com.example.app:")
  })

  it.effect("that signs out may frame only the apps it tells", () =>
    Effect.gen(function* () {
      const { headers } = yield* seen(
        Reply.cases.LoggedOut.make({
          frames: ["https://a.example/f?x=1", "https://b.example/f"],
        }),
      )
      const policy = headers.get("content-security-policy") ?? ""

      assert.include(policy, "frame-src https://a.example https://b.example")
      assert.include(policy, `script-src ${Scripts.leaveOnceLoaded.source}`)
    }),
  )

  it.effect("that is a page may not be framed, sniffed or said where it came from", () =>
    Effect.gen(function* () {
      const { headers } = yield* seen(Reply.cases.Refused.make({ code: "x", description: "y" }))

      assert.strictEqual(headers.get("x-frame-options"), "DENY")
      assert.strictEqual(headers.get("x-content-type-options"), "nosniff")
      assert.strictEqual(headers.get("referrer-policy"), "no-referrer")
      assert.strictEqual(
        headers.get("content-security-policy"),
        "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; script-src 'none'; connect-src 'none'; frame-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      )
    }),
  )

  it("may run and call what its page says", () => {
    const headers = Replies.pageHeaders({ script: "'self'", connect: "https://a.example" })

    assert.include(
      headers["content-security-policy"],
      "script-src 'self'; connect-src https://a.example; frame-src 'none'",
    )
  })
})

const decodeError = Schema.decodeEffect(
  Schema.fromJsonString(Schema.Record(Schema.String, Schema.String)),
)

describe("a failure", () => {
  it.effect.each([
    ["BadRequest", 400, null],
    ["Unauthenticated", 401, 'Basic error="c", error_description="d"'],
    ["Unauthorized", 401, 'Basic error="c", error_description="d"'],
    ["Forbidden", 403, 'Basic error="c", error_description="d"'],
    ["Unavailable", 500, null],
  ] as const)(
    "that is %s has the status %d, and a challenge where one helps",
    Effect.fn(function* ([standing, status, challenge]) {
      const reply = yield* seen(
        Reply.cases.Failed.make({
          code: "c",
          description: "d",
          standing,
          scheme: "Basic",
        }),
      )

      assert.strictEqual(reply.status, status)
      assert.strictEqual(reply.headers.get("www-authenticate"), challenge)
      assert.deepStrictEqual(yield* decodeError(reply.body), { error: "c", error_description: "d" })
      assert.isNull(reply.headers.get("dpop-nonce"))
    }),
  )

  it.effect("without a code says nothing, and only names its scheme", () =>
    Effect.gen(function* () {
      const reply = yield* seen(
        Reply.cases.Failed.make({
          code: "",
          description: "d",
          standing: "Unauthorized",
          scheme: "DPoP",
        }),
      )

      assert.strictEqual(reply.headers.get("www-authenticate"), "DPoP")
      assert.strictEqual(reply.body, "{}")
    }),
  )

  it.effect("brings a nonce when there is one", () =>
    Effect.gen(function* () {
      const reply = yield* seen(
        Reply.cases.Failed.make({
          code: "use_dpop_nonce",
          description: "d",
          standing: "BadRequest",
          scheme: "DPoP",
          nonce: "fresh",
        }),
      )

      assert.strictEqual(reply.headers.get("dpop-nonce"), "fresh")
    }),
  )
})

const session = SessionToken.make("s".repeat(43))

const browser = BrowserToken.make("b".repeat(43))

const cookiesOf = (changes: Partial<Answer>, stateCookie: boolean): ReadonlyArray<string> =>
  HttpServerResponse.toWeb(
    BrowserCookies.apply(
      { ...answer(Reply.cases.Empty.make({})), ...changes },
      HttpServerResponse.empty(),
      {
        stateCookie,
      },
    ),
  ).headers.getSetCookie()

describe("the cookies of an answer", () => {
  it("are none when nothing changed", () => {
    assert.deepStrictEqual(cookiesOf({}, true), [])
  })

  it("name the browser, out of the reach of scripts", () => {
    assert.deepStrictEqual(cookiesOf({ browser }, true), [
      `__Host-oidc-browser=${browser}; Path=/; HttpOnly; Secure; SameSite=Lax`,
    ])
  })

  it("start a session, and let apps watch it only where that is on", () => {
    const start = { session: SessionChange.cases.Start.make({ session, id: aSession }) }
    const watched = cookiesOf(start, true)
    const plain = cookiesOf(start, false)
    const own = `__Host-oidc-session=${session}; Path=/; HttpOnly; Secure; SameSite=Lax`

    assert.deepStrictEqual(plain, [own])
    assert.deepStrictEqual(watched, [
      own,
      `__Host-oidc-state=${aSession}; Path=/; Secure; SameSite=None`,
    ])
  })

  it("end a session", () => {
    const end = { session: SessionChange.cases.End.make({}) }
    const [own = "", watched = ""] = cookiesOf(end, true)

    assert.match(own, /^__Host-oidc-session=; Max-Age=0/)
    assert.match(watched, /^__Host-oidc-state=; Max-Age=0/)
    assert.strictEqual(cookiesOf(end, false).length, 1)
  })
})

describe("text in a page", () => {
  it.prop("has no mark that could end what it is in", [Schema.String], ([text]) => {
    const escaped = Html.escape(text)
    const back = escaped.replaceAll(/&#(\d+);/g, (_, code: string) =>
      String.fromCodePoint(Number(code)),
    )

    assert.notMatch(escaped, /[<>"']/)
    if (!/&#\d+;/.test(text)) assert.strictEqual(back, text)
  })
})

describe("the path of an endpoint", () => {
  it("is what a router takes", () => {
    assert.strictEqual(Replies.pathOf("/token"), "/token")
  })
})
