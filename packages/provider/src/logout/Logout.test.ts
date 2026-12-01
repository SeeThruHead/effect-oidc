import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Ref } from "effect"
import { TestClock } from "effect/testing"
import { Endpoints, type Call } from "../endpoint/Endpoint.ts"
import { InvalidRequest } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { Grants } from "../grant/Grants.ts"
import { BrowserToken, ClientId, InteractionId, SessionId, Subject } from "../identifier/Ids.ts"
import { Sessions } from "../session/Sessions.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { ada, callWith, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { IdTokens } from "../token/IdTokens.ts"
import { ConfirmationGone, EndSessionEndpoint } from "./EndSessionEndpoint.ts"
import { Logout, LogoutStepFailed, LogoutSteps, type Ended } from "./Logout.ts"
import { postLogoutRedirectUris } from "./internal/LogoutClient.ts"

const back = "https://app.example/signed-out"

const web = clientWith({
  metadata: { post_logout_redirect_uris: [back, `${back}?kept=1`] },
})

const other = clientWith({ id: ClientId.make("other") })

class Seen extends Context.Service<
  Seen,
  {
    readonly ended: Ref.Ref<ReadonlyArray<Ended>>
    readonly frames: Ref.Ref<ReadonlyArray<string>>
    readonly isBroken: Ref.Ref<boolean>
  }
>()("@effect-oidc/provider/logout/test/Seen") {
  static readonly layer = Layer.effect(
    Seen,
    Effect.gen(function* () {
      const ended = yield* Ref.make<ReadonlyArray<Ended>>([])
      const frames = yield* Ref.make<ReadonlyArray<string>>([])
      const isBroken = yield* Ref.make(false)
      yield* Features.add([
        LogoutSteps.entry(
          "a",
          Effect.fnUntraced(function* (each) {
            yield* Ref.update(ended, (all) => [...all, each])
            if (yield* Ref.get(isBroken)) return yield* new LogoutStepFailed({ cause: "broken" })

            return yield* Ref.get(frames)
          }),
        ),
        LogoutSteps.entry("b", () => Effect.succeed([])),
      ])

      return Seen.of({ ended, frames, isBroken })
    }),
  )
}

const hintFor = (hint: string, client: string, session?: SessionId) => ({
  subject: Subject.make(hint),
  client: ClientId.make(client),
  session: Option.fromUndefinedOr(session),
})

class Hints extends Context.Service<Hints, Ref.Ref<SessionId | undefined>>()(
  "@effect-oidc/provider/logout/test/Hints",
) {
  static readonly layer = Layer.effect(Hints, Ref.make<SessionId | undefined>(undefined))
}

const Verified = Layer.effect(
  IdTokens,
  Effect.gen(function* () {
    const current = yield* Hints

    return IdTokens.of({
      sign: () => Effect.die("never"),
      verifyHint: Effect.fnUntraced(function* (hint) {
        if (hint === "broken") return yield* new InvalidRequest({ description: "broken" })
        const session = yield* Ref.get(current)

        if (hint === "earlier")
          return hintFor("ada", "web", SessionId.make("01890a5d-ac96-774b-bcce-b302099a8057"))

        return hintFor("ada", hint, hint === "web" ? session : undefined)
      }),
    })
  }),
)

const Live = EndSessionEndpoint.layer.pipe(
  Layer.provideMerge(Logout.layer),
  Layer.provideMerge(
    Layer.mergeAll(Grants.layer, Sessions.layer, Seen.layer, Verified).pipe(
      Layer.provideMerge(Hints.layer),
    ),
  ),
  Layer.provideMerge(Foundation.layer({ clients: [web, other] })),
  Layer.provide(BunCrypto.layer),
)

const signedIn = Effect.gen(function* () {
  const sessions = yield* Sessions
  const { ended, frames, isBroken } = yield* Seen
  const hint = yield* Hints
  yield* Ref.set(ended, [])
  yield* Ref.set(frames, [])
  yield* Ref.set(isBroken, false)
  const at = yield* DateTime.now
  const started = yield* sessions.start({ account: ada.id, at })
  yield* Ref.set(hint, started.session.id)

  return started
})

const grantedIn = Effect.fnUntraced(function* (
  session: SessionId,
  scopes: string,
  client = web.id,
) {
  const grants = yield* Grants
  const at = yield* DateTime.now

  return yield* grants.open({
    client,
    signIn: { account: ada.id, at },
    session,
    scopes: scopesNamed(scopes),
  })
})

layer(Live)("ending a session", (test) => {
  test.effect("tells each step which apps were in it, and ends what does not work offline", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const grants = yield* Grants
      const sessions = yield* Sessions
      const { ended, frames } = yield* Seen
      const { session, token } = yield* signedIn
      const closing = yield* grantedIn(session.id, "openid")
      const again = yield* grantedIn(session.id, "openid email")
      const offline = yield* grantedIn(session.id, "openid offline_access", other.id)
      yield* grantedIn(session.id, "openid", ClientId.make("gone"))
      yield* Ref.set(frames, ["https://app.example/frame"])
      const shown = yield* logout.end(session)
      const active = yield* Effect.forEach([closing, again, offline], ({ id }) =>
        Effect.isSuccess(grants.active(id)),
      )

      assert.deepStrictEqual(shown, ["https://app.example/frame"])
      const told = yield* Ref.get(ended)
      assert.deepStrictEqual(
        told.map((each) => each.session),
        [session],
      )
      assert.sameDeepMembers(
        told.flatMap(({ clients }) => clients),
        [web, other],
      )
      assert.deepStrictEqual(active, [false, false, true])
      assert.deepStrictEqual(yield* sessions.find(token), Option.none())
    }),
  )

  test.effect("ends nothing when a step fails", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const sessions = yield* Sessions
      const { isBroken } = yield* Seen
      const { session, token } = yield* signedIn
      yield* Ref.set(isBroken, true)
      const error = yield* Effect.flip(logout.end(session))

      assert.strictEqual(error._tag, "LogoutStepFailed")
      assert.isTrue(Option.isSome(yield* sessions.find(token)))
    }),
  )
})

const asked = (parameters: Readonly<Record<string, string>>, changes: Partial<Call> = {}) =>
  Installed.answerOf("end_session", callWith(parameters, { method: "GET", ...changes }))

const ended = { _tag: "End" } as const

const isOver = Effect.fnUntraced(function* (token: Effect.Success<typeof signedIn>["token"]) {
  const sessions = yield* Sessions

  return Option.isNone(yield* sessions.find(token))
})

layer(Live)("an app that asks to sign the person out", (test) => {
  test.effect("has it done at once when it shows the session's own ID token", () =>
    Effect.gen(function* () {
      const { token } = yield* signedIn
      const answered = yield* asked(
        { id_token_hint: "web", post_logout_redirect_uri: back, state: "a b" },
        { session: token },
      )

      assert.deepStrictEqual(answered, {
        session: ended,
        reply: { _tag: "Redirect", location: `${back}?state=a+b` },
      })
      assert.isTrue(yield* isOver(token))
    }),
  )

  test.effect("gets the person back with the state behind what is there, or as it was", () =>
    Effect.gen(function* () {
      const uri = `${back}?kept=1`
      const withState = yield* asked({
        id_token_hint: "web",
        post_logout_redirect_uri: uri,
        state: "s",
      })
      const without = yield* asked({ id_token_hint: "web", post_logout_redirect_uri: uri })

      assert.deepInclude(withState.reply, { location: `${uri}&state=s` })
      assert.deepInclude(without.reply, { location: uri })
    }),
  )

  test.effect("is shown a page first when other apps must be told in the browser", () =>
    Effect.gen(function* () {
      const { token } = yield* signedIn
      const { frames } = yield* Seen
      yield* Ref.set(frames, ["https://app.example/frame"])
      const answered = yield* asked(
        { id_token_hint: "web", post_logout_redirect_uri: back },
        { session: token },
      )

      assert.deepStrictEqual(answered.reply, {
        _tag: "LoggedOut",
        frames: ["https://app.example/frame"],
        next: back,
      })
    }),
  )

  test.effect("has nothing to wait for when nobody is signed in", () =>
    Effect.gen(function* () {
      const plain = yield* asked({})
      const returning = yield* asked({ client_id: "web", post_logout_redirect_uri: back })

      assert.deepStrictEqual(plain, {
        session: ended,
        reply: { _tag: "LoggedOut", frames: [] },
      })
      assert.deepInclude(returning.reply, { location: back })
    }),
  )

  describe("is refused", () => {
    test.effect.each([
      ["with a hint that is broken", { id_token_hint: "broken" }],
      ["with another app's name", { id_token_hint: "web", client_id: "other" }],
      ["of an app nobody knows", { client_id: "unknown" }],
      ["to go back to nobody", { post_logout_redirect_uri: back }],
      ["to go back elsewhere", { client_id: "web", post_logout_redirect_uri: `${back}/x` }],
      ["to go back to another app", { client_id: "other", post_logout_redirect_uri: back }],
    ] as const)(
      "%s",
      Effect.fn(function* ([, parameters]) {
        const { token } = yield* signedIn
        const { reply } = yield* asked(parameters, { session: token })

        assert.deepInclude(reply, { _tag: "Refused", code: "invalid_request" })
        assert.isFalse(yield* isOver(token))
      }),
    )

    test.effect("while something behind it is down", () =>
      Effect.gen(function* () {
        const { token } = yield* signedIn
        const replies = yield* Effect.all([
          Failing.during("clients", asked({ client_id: "web" })),
          Failing.during("find sessions", asked({}, { session: token })),
          Failing.during("insert logouts", asked({}, { session: token })),
        ])

        replies.map(({ reply }) => assert.deepInclude(reply, { code: "server_error" }))
      }),
    )
  })

  test.effect("is announced", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoints, "end_session")

      assert.deepInclude(endpoint, { methods: ["GET", "POST"] })
      assert.deepStrictEqual(yield* Installed.announced("end_session"), {
        end_session_endpoint: `${issuer}/end-session`,
      })
    }),
  )
})

layer(Live)("a person who is asked first", (test) => {
  const askedFirst = Effect.fnUntraced(function* (
    parameters: Readonly<Record<string, string>>,
    changes: Partial<Call> = {},
  ) {
    const { token } = yield* signedIn
    const answered = yield* asked(parameters, { session: token, ...changes })
    const interaction =
      answered.reply._tag === "ConfirmLogout"
        ? Option.some(answered.reply.interaction)
        : Option.none()
    const browser = Option.getOrThrow(Option.fromUndefinedOr(answered.browser))

    return { token, browser, interaction: Option.getOrThrow(interaction) }
  })

  test.effect("is so when the app did not show this session's token, and stays signed in", () =>
    Effect.gen(function* () {
      const { token } = yield* askedFirst({})
      const { token: others } = yield* askedFirst({ id_token_hint: "other" })
      const { token: earlier } = yield* askedFirst({ id_token_hint: "earlier" })

      assert.isFalse(yield* isOver(token))
      assert.isFalse(yield* isOver(others))
      assert.isFalse(yield* isOver(earlier))
    }),
  )

  test.effect("is signed out on agreeing, and goes back to the app", () =>
    Effect.gen(function* () {
      const { confirm } = yield* EndSessionEndpoint
      const mine = BrowserToken.make("m".repeat(43))
      const { browser, interaction, token } = yield* askedFirst(
        { client_id: "web", post_logout_redirect_uri: back },
        { browser: mine },
      )
      const answered = yield* confirm({ interaction, call: { browser, session: token } })

      assert.strictEqual(browser, mine)
      assert.deepStrictEqual(answered, {
        session: ended,
        reply: { _tag: "Redirect", location: back },
      })
      assert.isTrue(yield* isOver(token))
    }),
  )

  test.effect("may have been signed out meanwhile", () =>
    Effect.gen(function* () {
      const { confirm } = yield* EndSessionEndpoint
      const { browser, interaction } = yield* askedFirst({})
      const { reply } = yield* confirm({ interaction, call: { browser } })

      assert.deepStrictEqual(reply, { _tag: "LoggedOut", frames: [] })
    }),
  )

  test.effect("must agree in the same browser, in time and once", () =>
    Effect.gen(function* () {
      const { confirm } = yield* EndSessionEndpoint
      const { browser, interaction, token } = yield* askedFirst({})
      const late = yield* askedFirst({})
      const call = { browser, session: token }
      const before = yield* Effect.all([
        Effect.flip(confirm({ interaction, call: { session: token } })),
        Effect.flip(
          confirm({ interaction, call: { ...call, browser: BrowserToken.make("x".repeat(43)) } }),
        ),
        Effect.flip(confirm({ interaction: InteractionId.make("x".repeat(43)), call })),
      ])
      const isOpenStill = !(yield* isOver(token))
      yield* confirm({ interaction, call })
      const again = yield* Effect.flip(confirm({ interaction, call }))
      yield* TestClock.adjust("1 hour")
      const over = yield* Effect.flip(
        confirm({ interaction: late.interaction, call: { browser: late.browser } }),
      )

      ;[...before, again, over].map(({ _tag }) => assert.strictEqual(_tag, "ConfirmationGone"))
      assert.isTrue(isOpenStill)
      assert.include(new ConfirmationGone().message, "start again")
    }),
  )

  test.effect("has to wait while something behind it is down", () =>
    Effect.gen(function* () {
      const { confirm } = yield* EndSessionEndpoint
      const { browser, interaction, token } = yield* askedFirst({})
      const call = { browser, session: token }
      const error = yield* Effect.flip(
        Failing.during("find logouts", confirm({ interaction, call })),
      )

      assert.strictEqual(error._tag, "LogoutUnavailable")
    }),
  )
})

describe("the addresses an app may be gone back to", () => {
  it("are those it registered", () => {
    assert.deepStrictEqual(postLogoutRedirectUris(web).map(String), [back, `${back}?kept=1`])
    assert.deepStrictEqual(postLogoutRedirectUris(other), [])
    assert.deepStrictEqual(
      postLogoutRedirectUris(clientWith({ metadata: { post_logout_redirect_uris: 1 } })),
      [],
    )
  })
})
