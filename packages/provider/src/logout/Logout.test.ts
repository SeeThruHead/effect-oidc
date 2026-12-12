import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Ref } from "effect"
import { TestClock } from "effect/testing"
import { Endings } from "../account/Endings.ts"
import { Endpoints, Reply, SessionChange, type Call } from "../endpoint/Endpoint.ts"
import { InvalidRequest } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import type { Grant } from "../grant/Grant.ts"
import { Grants } from "../grant/Grants.ts"
import { BrowserToken, ClientId, InteractionId, SessionId, Subject } from "../identifier/Ids.ts"
import { Found, SignInHolders } from "../interaction/SignInHolders.ts"
import { Sessions, type Session } from "../session/Sessions.ts"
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
    readonly dropped: Ref.Ref<ReadonlyArray<BrowserToken>>
    readonly begun: Ref.Ref<Option.Option<Session>>
    readonly whenTold: Ref.Ref<Effect.Effect<void, never, Grants>>
  }
>()("@effect-oidc/provider/logout/test/Seen") {
  static readonly layer = Layer.effect(
    Seen,
    Effect.gen(function* () {
      const ended = yield* Ref.make<ReadonlyArray<Ended>>([])
      const frames = yield* Ref.make<ReadonlyArray<string>>([])
      const isBroken = yield* Ref.make(false)
      const dropped = yield* Ref.make<ReadonlyArray<BrowserToken>>([])
      const begun = yield* Ref.make(Option.none<Session>())
      const whenTold = yield* Ref.make<Effect.Effect<void, never, Grants>>(Effect.void)
      const grants = yield* Grants
      yield* Features.add([
        LogoutSteps.entry(
          "a",
          Effect.fnUntraced(function* (each) {
            yield* Ref.update(ended, (all) => [...all, each])
            const then = yield* Ref.getAndSet(whenTold, Effect.void)
            yield* Effect.provideService(then, Grants, grants)
            if (yield* Ref.get(isBroken)) return yield* new LogoutStepFailed({ cause: "broken" })

            return yield* Ref.get(frames)
          }),
        ),
        LogoutSteps.entry("b", () => Effect.succeed([])),
        SignInHolders.entry("noting", {
          hold: () => Effect.void,
          take: () => Effect.succeed(Found.Nothing()),
          drop: (browser) =>
            Effect.andThen(
              Ref.update(dropped, (all) => [...all, browser]),
              Ref.getAndSet(begun, Option.none()),
            ),
        }),
      ])

      return Seen.of({ begun, dropped, ended, frames, isBroken, whenTold })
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
  Layer.provideMerge(Endings.layer),
  Layer.provideMerge(
    Layer.mergeAll(Sessions.layer, Seen.layer, Verified).pipe(
      Layer.provideMerge(Grants.layer),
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
        told.map(({ account, scope }) => ({ account, scope })),
        [{ account: ada.id, scope: "Session" }],
      )
      assert.sameDeepMembers(
        told.flatMap(({ left }) => left),
        [
          { client: web, sessions: [session.id] },
          { client: other, sessions: [session.id] },
        ],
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

const isWorking = Effect.fnUntraced(function* ({ id }: Grant) {
  const grants = yield* Grants

  return yield* Effect.isSuccess(grants.active(id))
})

const toldOf = Effect.gen(function* () {
  const { ended } = yield* Seen
  const all = yield* Ref.getAndSet(ended, [])

  return all.map(({ left, scope }) => [scope, ...left.map(({ client }) => client.id)])
})

const asLate = (session: Session, scopes = "openid", client = web.id) =>
  Effect.flatMap(Grants, (grants) =>
    grants.open({
      client,
      signIn: session.signIn,
      session: session.id,
      scopes: scopesNamed(scopes),
    }),
  )

layer(Live)("what overlaps with an ending", (test) => {
  test.effect("a grant opened in a session that has ended never works, unless offline", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const { session } = yield* signedIn
      yield* logout.end(session)
      const late = yield* asLate(session)
      const offline = yield* asLate(session, "openid offline_access")

      assert.isFalse(yield* isWorking(late))
      assert.isTrue(yield* isWorking(offline))
    }),
  )

  test.effect("an app that came while the others were told is told too", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const { whenTold } = yield* Seen
      const { session } = yield* signedIn
      yield* grantedIn(session.id, "openid")
      yield* Ref.set(whenTold, Effect.asVoid(Effect.orDie(asLate(session, "openid", other.id))))
      yield* logout.end(session)

      assert.deepStrictEqual(yield* toldOf, [
        ["Session", "web"],
        ["Session", "other"],
      ])
    }),
  )

  test.effect("ends every grant and session of the account, offline too, and what comes late", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const sessions = yield* Sessions
      yield* logout.endAccount(ada.id)
      const { session, token } = yield* signedIn
      const another = yield* sessions.start({ account: ada.id, at: yield* DateTime.now })
      const offline = yield* asLate(session, "openid offline_access")
      const machine = yield* Effect.flatMap(Grants, (grants) =>
        grants.open({ client: web.id, scopes: scopesNamed("openid") }),
      )
      const device = yield* Effect.flatMap(Grants, (grants) =>
        grants.open({ client: web.id, signIn: session.signIn, scopes: scopesNamed("openid") }),
      )
      const closed = yield* grantedIn(another.session.id, "openid", other.id)
      yield* Effect.flatMap(Grants, (grants) => grants.revoke(closed.id))
      yield* logout.endAccount(ada.id)
      const told = yield* toldOf
      const late = yield* asLate(session, "openid offline_access")
      const start = yield* sessions.start({ ...session.signIn, asOf: session.signIn.asOf ?? 0 })
      const working = yield* Effect.forEach([offline, late, device, machine], isWorking)

      assert.deepStrictEqual(told, [["Account", "web"]])
      assert.deepStrictEqual(working, [false, false, false, true])
      assert.deepStrictEqual(
        [yield* sessions.find(token), yield* sessions.find(start.token)],
        [Option.none(), Option.none()],
      )
      assert.deepStrictEqual(yield* sessions.ofAccount(ada.id), [])
    }),
  )

  test.effect("a session that is kept goes on, and its earlier grants do not", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const sessions = yield* Sessions
      yield* signedIn
      const { session, token } = yield* signedIn
      const before = yield* asLate(session)
      yield* logout.endAccount(ada.id, { keep: session })
      const kept = yield* Effect.flatMap(sessions.find(token), Effect.fromOption)
      const after = yield* asLate(kept)

      assert.isFalse(yield* isWorking(before))
      assert.isTrue(yield* isWorking(after))
      assert.deepStrictEqual(
        (yield* sessions.ofAccount(ada.id)).map(({ id }) => id),
        [session.id],
      )
    }),
  )

  test.effect("a session that ended meanwhile is not kept", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const sessions = yield* Sessions
      const endings = yield* Endings
      const { session, token } = yield* signedIn
      yield* endings.endAccount(ada.id)
      yield* logout.endAccount(ada.id, { keep: session })

      assert.deepStrictEqual(yield* sessions.find(token), Option.none())
    }),
  )

  test.effect("ends one app's grants and tells that app, and nothing else", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const { session } = yield* signedIn
      const gone = yield* asLate(session, "openid offline_access")
      const stays = yield* asLate(session, "openid", other.id)
      yield* logout.endApp(ada.id, web.id)
      const told = yield* toldOf
      yield* logout.endApp(ada.id, web.id)

      assert.deepStrictEqual([yield* isWorking(gone), yield* isWorking(stays)], [false, true])
      assert.deepStrictEqual(told, [["Account", "web"]])
      assert.deepStrictEqual(yield* toldOf, [])
    }),
  )

  test.effect("ends access before anyone is told, and tells them when tried again", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const { isBroken } = yield* Seen
      yield* logout.endAccount(ada.id)
      const { session } = yield* signedIn
      const grant = yield* asLate(session)
      yield* Ref.set(isBroken, true)
      const error = yield* Effect.flip(logout.endAccount(ada.id))
      const isDead = !(yield* isWorking(grant))
      yield* Ref.set(isBroken, false)
      yield* toldOf
      yield* logout.endAccount(ada.id)

      assert.strictEqual(error._tag, "LogoutStepFailed")
      assert.isTrue(isDead)
      assert.deepStrictEqual(yield* toldOf, [["Account", "web"]])
    }),
  )
})

const asked = (parameters: Readonly<Record<string, string>>, changes: Partial<Call> = {}) =>
  Installed.answerOf("end_session", callWith(parameters, { method: "GET", ...changes }))

const ended = SessionChange.cases.End.make({})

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
        reply: Reply.cases.Redirect.make({ location: `${back}?state=a+b` }),
      })
      assert.isTrue(yield* isOver(token))
    }),
  )

  test.effect("has what was held for the browser dropped, signed in or not", () =>
    Effect.gen(function* () {
      const { begun, dropped } = yield* Seen
      const overlapping = yield* signedIn
      const { token } = yield* signedIn
      yield* Ref.set(begun, Option.some(overlapping.session))
      const [one, two] = [BrowserToken.make("1".repeat(43)), BrowserToken.make("2".repeat(43))]
      yield* Ref.set(dropped, [])
      yield* asked({ id_token_hint: "web" }, { session: token, browser: one })
      yield* asked({}, { browser: two })
      yield* asked({})

      assert.deepStrictEqual(yield* Ref.get(dropped), [one, two])
      assert.isTrue(yield* isOver(overlapping.token))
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

      assert.deepStrictEqual(
        answered.reply,
        Reply.cases.LoggedOut.make({
          frames: ["https://app.example/frame"],
          next: back,
        }),
      )
    }),
  )

  test.effect("has nothing to wait for when nobody is signed in", () =>
    Effect.gen(function* () {
      const plain = yield* asked({})
      const returning = yield* asked({ client_id: "web", post_logout_redirect_uri: back })

      assert.deepStrictEqual(plain, {
        session: ended,
        reply: Reply.cases.LoggedOut.make({ frames: [] }),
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

        assert.strictEqual(reply._tag, "Refused")
        assert.deepInclude(reply, { code: "invalid_request" })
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
    const interaction = Reply.guards.ConfirmLogout(answered.reply)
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
      const { confirm, nextOf } = yield* EndSessionEndpoint
      const mine = BrowserToken.make("m".repeat(43))
      const { browser, interaction, token } = yield* askedFirst(
        { client_id: "web", post_logout_redirect_uri: back },
        { browser: mine },
      )
      const next = yield* nextOf({ interaction, call: { browser } })
      const none = yield* Effect.flip(nextOf({ interaction, call: {} }))
      const answered = yield* confirm({ interaction, call: { browser, session: token } })

      assert.deepStrictEqual(next, Option.some(back))
      assert.strictEqual(none._tag, "ConfirmationGone")
      assert.strictEqual(browser, mine)
      assert.deepStrictEqual(answered, {
        session: ended,
        reply: Reply.cases.Redirect.make({ location: back }),
      })
      assert.isTrue(yield* isOver(token))
    }),
  )

  test.effect("may have been signed out meanwhile", () =>
    Effect.gen(function* () {
      const { confirm } = yield* EndSessionEndpoint
      const { browser, interaction } = yield* askedFirst({})
      const { reply } = yield* confirm({ interaction, call: { browser } })

      assert.deepStrictEqual(reply, Reply.cases.LoggedOut.make({ frames: [] }))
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
