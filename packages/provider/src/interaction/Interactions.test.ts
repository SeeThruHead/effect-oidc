import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Predicate, Ref, Schema } from "effect"
import { TestClock } from "effect/testing"
import { Authorization, type Attempt } from "../authorization/Authorization.ts"
import { RequestExtensions, extensionEntry } from "../authorization/RequestExtensions.ts"
import { Reply, SessionChange, answer } from "../endpoint/Endpoint.ts"
import type { OAuthError } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { AccountId, BrowserToken, ClientId, InteractionId } from "../identifier/Ids.ts"
import { Sessions, type Session } from "../session/Sessions.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import { ada, callback, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { Consents } from "./Consents.ts"
import { Interaction, Question, nothingPerformed } from "./Interaction.ts"
import { InteractionGone, Interactions, type Visit } from "./Interactions.ts"
import { Found, SignInHolders } from "./SignInHolders.ts"

class Asked extends Context.Service<
  Asked,
  {
    readonly attempts: Ref.Ref<ReadonlyArray<Attempt>>
    readonly denials: Ref.Ref<ReadonlyArray<OAuthError>>
  }
>()("@effect-oidc/provider/interaction/test/Asked") {
  static readonly layer = Layer.effect(
    Asked,
    Effect.gen(function* () {
      const attempts = yield* Ref.make<ReadonlyArray<Attempt>>([])
      const denials = yield* Ref.make<ReadonlyArray<OAuthError>>([])

      return Asked.of({ attempts, denials })
    }),
  )
}

const Recording = Layer.effect(
  Authorization,
  Effect.map(Asked, ({ attempts, denials }) =>
    Authorization.of({
      advance: (attempt) =>
        Effect.as(
          Ref.update(attempts, (all) => [...all, attempt]),
          answer(Reply.cases.Redirect.make({ location: "/advanced" })),
        ),
      deny: (_, error) =>
        Effect.as(
          Ref.update(denials, (all) => [...all, error]),
          answer(Reply.cases.Redirect.make({ location: "/denied" })),
        ),
    }),
  ),
)

const Described = Layer.effectDiscard(
  Features.add([
    extensionEntry({
      name: "amount",
      asksEveryTime: true,
      describe: (value) => (Predicate.isString(value) ? [`Pay ${value}`] : []),
      read: () => Effect.succeedNone,
    }),
  ]),
)

const Live = Interactions.layer.pipe(
  Layer.provideMerge(
    Layer.mergeAll(
      Recording,
      Consents.layer,
      Sessions.layer,
      RequestExtensions.layer,
      Described,
    ).pipe(Layer.provideMerge(Asked.layer)),
  ),
  Layer.provideMerge(Foundation.layer()),
  Layer.provide(BunCrypto.layer),
)

class Begun extends Context.Service<Begun, Ref.Ref<Option.Option<Session>>>()(
  "@effect-oidc/provider/interaction/test/Begun",
) {
  static readonly layer = Layer.effect(Begun, Ref.make(Option.none<Session>()))
}

class Holding extends Context.Service<Holding, Ref.Ref<ReadonlyArray<string>>>()(
  "@effect-oidc/provider/interaction/test/Holding",
) {
  static readonly layer = Layer.effect(
    Holding,
    Effect.gen(function* () {
      const done = yield* Ref.make<ReadonlyArray<string>>([])
      const started = yield* Begun
      const note = (text: string) => Ref.update(done, (all) => [...all, text])
      yield* Features.add([
        SignInHolders.entry("noting", {
          hold: ({ request: { target }, signIn }) =>
            note(`held ${signIn.account} ${String(signIn.asOf)} for ${target.client}`),
          take: () => Effect.succeed(Found.Nothing()),
          drop: () => Effect.andThen(note("dropped"), Ref.get(started)),
        }),
      ])

      return done
    }),
  )
}

const web = clientWith()

const led = clientWith({
  id: ClientId.make("led"),
  metadata: { initiate_login_uri: "https://app.example/start?kept=1" },
})

const odd = clientWith({
  id: ClientId.make("odd"),
  metadata: { initiate_login_uri: "javascript:alert(1)", client_uri: "https://elsewhere.example" },
})

const HoldingLive = Interactions.layer.pipe(
  Layer.provideMerge(
    Layer.mergeAll(
      Recording,
      Consents.layer,
      Sessions.layer,
      RequestExtensions.layer,
      Described,
      Holding.layer,
    ).pipe(Layer.provideMerge(Asked.layer), Layer.provideMerge(Begun.layer)),
  ),
  Layer.provideMerge(Foundation.layer({ clients: [web, led, odd] })),
  Layer.provide(BunCrypto.layer),
)

const request: Interaction["request"] = {
  client: ClientId.make("web"),
  responseType: "code",
  target: { client: ClientId.make("web"), redirectUri: callback, mode: "query" },
  scopes: scopesNamed("openid email"),
  prompts: [],
  extensions: { amount: "5" },
}

const opened = Effect.fnUntraced(function* (
  question: Question,
  changes: Partial<Interaction> = {},
) {
  const secrets = yield* Secrets
  const table = yield* Table.makeSecret("interactions", Interaction)
  const id = yield* secrets.mint((text) => InteractionId.make(text))
  const browser = yield* secrets.mint((text) => BrowserToken.make(text))
  const now = yield* DateTime.now
  const expiresAt = DateTime.add(now, { hours: 1 })
  yield* table.insert(
    id,
    {
      browser: yield* secrets.hash(browser),
      request,
      performed: nothingPerformed,
      question,
      expiresAt,
      ...changes,
    },
    { expiresAt },
  )
  const visit: Visit = {
    interaction: id,
    browser: Option.some(browser),
    session: Option.none(),
  }

  return visit
})

const signedIn = Effect.fnUntraced(function* (visit: Visit, account: string = ada.id) {
  const sessions = yield* Sessions
  const at = yield* DateTime.now
  const { session, token } = yield* sessions.start({ account: AccountId.make(account), at })

  return { session, visit: { ...visit, session: Option.some(token) } }
})

const lastAttempt = Effect.gen(function* () {
  const { attempts } = yield* Asked
  const all = yield* Ref.get(attempts)

  return Option.getOrThrow(Option.fromUndefinedOr(all.at(-1)))
})

const login = Question.cases.Login.make({})

const account = Question.cases.Account.make({ current: ada.id })

const consent = Question.cases.Consent.make({ account: ada.id })

const tagOf = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.map(Effect.flip(effect), ({ _tag }) => _tag)

layer(Live)("an interaction", (it) => {
  it.effect("shows what is asked, for which app and what for", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const visit = yield* opened(consent)
      const shown = yield* interactions.show(visit)
      const again = yield* interactions.show(visit)

      assert.deepStrictEqual(shown, {
        client: clientWith(),
        question: consent,
        request,
        details: ["Pay 5"],
        expiresAt: DateTime.add(yield* DateTime.now, { hours: 1 }),
      })
      assert.deepStrictEqual(again, shown)
    }),
  )

  describe("is gone", () => {
    it.effect("for another browser, or none", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const visit = yield* opened(login)
        const other = Option.some(BrowserToken.make("b".repeat(43)))
        const tags = yield* Effect.all([
          tagOf(interactions.show({ ...visit, browser: other })),
          tagOf(interactions.show({ ...visit, browser: Option.none() })),
          tagOf(interactions.signIn({ ...visit, browser: other }, { account: ada.id })),
          tagOf(interactions.deny({ ...visit, browser: other })),
        ])

        tags.map((tag) => assert.strictEqual(tag, "InteractionGone"))
      }),
    )

    it.effect("when it was never there, its time is up or its app is gone", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const visit = yield* opened(login)
        const gone = { ...request, client: ClientId.make("gone") }
        const appless = yield* opened(login, { request: gone })
        const unknown = { ...visit, interaction: InteractionId.make("i".repeat(43)) }
        const before = yield* Effect.all([
          tagOf(interactions.show(unknown)),
          tagOf(interactions.show(appless)),
        ])
        yield* TestClock.adjust("1 hour")
        const after = yield* tagOf(interactions.show(visit))

        assert.deepStrictEqual(
          [...before, after],
          ["InteractionGone", "InteractionGone", "InteractionGone"],
        )
        assert.include(new InteractionGone({}).message, "start again")
      }),
    )

    it.effect("once it was answered, and only one answer counts", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const visit = yield* opened(login)
        const results = yield* Effect.forEach(
          Array.from({ length: 5 }),
          () => Effect.isSuccess(interactions.signIn(visit, { account: ada.id })),
          { concurrency: "unbounded" },
        )
        const raced = yield* opened(login)
        const lost = yield* tagOf(
          Failing.during("lost", interactions.signIn(raced, { account: ada.id })),
        )

        assert.strictEqual(results.filter((isAnswered) => isAnswered).length, 1)
        assert.strictEqual(lost, "InteractionGone")
      }),
    )
  })

  describe("that asks to sign in", () => {
    it.effect("starts a session and goes on", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const sessions = yield* Sessions
        const visit = yield* opened(login)
        yield* TestClock.adjust("5 seconds")
        const now = yield* DateTime.now
        const answered = yield* interactions.signIn(visit, { account: ada.id, amr: ["pwd"] })
        const attempt = yield* lastAttempt
        const session = Option.getOrThrow(attempt.session)
        const started = SessionChange.guards.Start(answered.session)
          ? Option.some(answered.session)
          : Option.none()
        const { id, session: token } = Option.getOrThrow(started)

        assert.deepStrictEqual(session.signIn, {
          account: ada.id,
          amr: ["pwd"],
          at: now,
          asOf: 0,
        })
        assert.deepStrictEqual(attempt.performed, { login: true, select: false, consent: false })
        assert.deepStrictEqual(attempt.request, request)
        assert.deepStrictEqual(yield* sessions.find(token), Option.some(session))
        assert.strictEqual(id, session.id)
        assert.deepInclude(answered.reply, { location: "/advanced" })
      }),
    )

    it.effect("ends the session there was", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const sessions = yield* Sessions
        const { visit } = yield* signedIn(yield* opened(login), "bob")
        yield* interactions.signIn(visit, { account: ada.id })
        const old = yield* sessions.find(Option.getOrThrow(visit.session))

        assert.deepStrictEqual(old, Option.none())
      }),
    )

    it.effect("is not answered by agreeing or by keeping the account", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const { visit } = yield* signedIn(yield* opened(login))
        const tags = yield* Effect.all([
          tagOf(interactions.consent(visit, [])),
          tagOf(interactions.keepAccount(visit)),
        ])

        assert.deepStrictEqual(tags, ["InteractionGone", "InteractionGone"])
      }),
    )
  })

  describe("that asks which account", () => {
    it.effect("goes on with the one there is", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const { session, visit } = yield* signedIn(yield* opened(account))
        yield* interactions.keepAccount(visit)
        const attempt = yield* lastAttempt

        assert.deepStrictEqual(attempt.performed, { login: false, select: true, consent: false })
        assert.deepStrictEqual(attempt.session, Option.some(session))
      }),
    )

    it.effect("takes another sign-in too", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const { visit } = yield* signedIn(yield* opened(account))
        yield* interactions.signIn(visit, { account: AccountId.make("bob") })
        const attempt = yield* lastAttempt

        assert.strictEqual(Option.getOrThrow(attempt.session).signIn.account, "bob")
      }),
    )

    it.effect("is not answered by somebody else, or nobody", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const visit = yield* opened(account)
        const { visit: bob } = yield* signedIn(visit, "bob")
        const tags = yield* Effect.all([
          tagOf(interactions.keepAccount(visit)),
          tagOf(interactions.keepAccount(bob)),
        ])

        assert.deepStrictEqual(tags, ["InteractionGone", "InteractionGone"])
      }),
    )
  })

  describe("that asks for agreement", () => {
    it.effect("goes on with what was agreed to, and remembers it", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const consents = yield* Consents
        const { visit } = yield* signedIn(yield* opened(consent))
        yield* interactions.consent(visit, scopesNamed("openid phone"))
        const attempt = yield* lastAttempt
        const kept = yield* consents.granted({ account: ada.id, client: request.client })

        assert.deepStrictEqual(attempt.request.scopes, scopesNamed("openid"))
        assert.deepStrictEqual(attempt.performed, { login: false, select: false, consent: true })
        assert.deepStrictEqual(kept, scopesNamed("openid"))
      }),
    )

    it.effect("is not answered by somebody else, or by signing in", () =>
      Effect.gen(function* () {
        const interactions = yield* Interactions
        const { visit } = yield* signedIn(yield* opened(consent), "bob")
        const tags = yield* Effect.all([
          tagOf(interactions.consent(visit, [])),
          tagOf(interactions.signIn(visit, { account: ada.id })),
        ])

        assert.deepStrictEqual(tags, ["InteractionGone", "InteractionGone"])
      }),
    )
  })

  it.effect("that is declined tells the app, once", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const { denials } = yield* Asked
      const visit = yield* opened(login)
      const { reply } = yield* interactions.deny(visit)
      const again = yield* tagOf(interactions.deny(visit))
      const [error] = yield* Ref.get(denials)

      assert.deepInclude(reply, { location: "/denied" })
      assert.strictEqual(error?._tag, "AccessDenied")
      assert.strictEqual(again, "InteractionGone")
    }),
  )

  it.effect("is unavailable while something behind it is", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const visit = yield* opened(login)
      const { visit: agreeing } = yield* signedIn(yield* opened(consent))
      const tags = yield* Effect.all([
        tagOf(Failing.during("find interactions", interactions.show(visit))),
        tagOf(Failing.during("clients", interactions.show(visit))),
        tagOf(Failing.during("insert sessions", interactions.signIn(visit, { account: ada.id }))),
        tagOf(Failing.during("insert consents", interactions.consent(agreeing, []))),
        tagOf(Failing.during("find interactions", interactions.keepAccount(visit))),
        tagOf(Failing.during("remove interactions", interactions.deny(yield* opened(login)))),
      ])

      tags.map((tag) => assert.strictEqual(tag, "InteractionsUnavailable"))
    }),
  )
})

const doneSince = Effect.flatMap(Holding, (done) => Ref.getAndSet(done, []))

layer(HoldingLive)("an interaction that ran out, where a late sign-in is held", (it) => {
  const late = Effect.fnUntraced(function* (question: Question, client = web.id) {
    const visit = yield* opened(question, { request: { ...request, client } })
    yield* TestClock.adjust("1 hour")

    return visit
  })

  it.effect("still asks who it is, and holds the answer", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const sessions = yield* Sessions
      const visit = yield* late(login)
      const shown = yield* interactions.show(visit)
      const error = yield* Effect.flip(interactions.signIn(visit, { account: ada.id }))
      const again = yield* tagOf(interactions.signIn(visit, { account: ada.id }))

      assert.strictEqual(shown.client.id, web.id)
      assert.strictEqual(error._tag, "SignInHeld")
      assert.include(error, { app: web.name })
      assert.include(error.message, web.name)
      assert.deepInclude(error, {
        problemPage: { code: "signed_in", status: 200, title: "You are signed in" },
      })
      assert.strictEqual(again, "InteractionGone")
      assert.deepStrictEqual(yield* doneSince, ["held ada 0 for web"])
      assert.deepStrictEqual(yield* sessions.ofAccount(ada.id), [])
    }),
  )

  it.effect("keeps when the sign-in began, where that is known", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const visit = yield* late(account)
      const { visit: known } = yield* signedIn(visit)
      yield* Effect.flip(interactions.signIn(known, { account: ada.id, asOf: 7 }))

      assert.deepStrictEqual(yield* doneSince, ["held ada 7 for web"])
    }),
  )

  it.effect("leads to where the app starts a sign-in, when it says", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const visit = yield* late(login, led.id)
      const { reply, session } = yield* interactions.signIn(visit, { account: ada.id })

      assert.deepStrictEqual(
        reply,
        Reply.cases.Redirect.make({
          location: `https://app.example/start?kept=1&iss=${encodeURIComponent(issuer)}`,
        }),
      )
      assert.strictEqual(session._tag, "Keep")
    }),
  )

  it.effect("that takes no answer says where the app starts again", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const visit = yield* late(consent, led.id)
      const error = yield* Effect.flip(interactions.show(visit))
      const next = Schema.is(InteractionGone)(error) ? error.next : undefined

      assert.strictEqual(next, `https://app.example/start?kept=1&iss=${encodeURIComponent(issuer)}`)
    }),
  )

  it.effect("leads nowhere but there", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const visit = yield* late(login, odd.id)
      const error = yield* Effect.flip(interactions.signIn(visit, { account: ada.id }))
      const asked = yield* late(consent, odd.id)
      const gone = yield* Effect.flip(interactions.show(asked))

      assert.strictEqual(error._tag, "SignInHeld")
      assert.notProperty(gone, "next")
    }),
  )

  it.effect("takes no other answer", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const asked = yield* late(consent)
      const { visit: known } = yield* signedIn(yield* late(account))
      const asking = yield* late(login)
      const tags = yield* Effect.all([
        tagOf(interactions.show(asked)),
        tagOf(interactions.keepAccount(known)),
        tagOf(interactions.deny(asking)),
      ])

      tags.map((tag) => assert.strictEqual(tag, "InteractionGone"))
    }),
  )

  it.effect("in time is answered as ever, and drops what was held and what that had started", () =>
    Effect.gen(function* () {
      const interactions = yield* Interactions
      const sessions = yield* Sessions
      const begun = yield* Begun
      const at = yield* DateTime.now
      const old = yield* sessions.start({ account: ada.id, at })
      yield* Ref.set(begun, Option.some(old.session))
      yield* doneSince
      const visit = yield* opened(login)
      const { session } = yield* interactions.signIn(visit, { account: ada.id })

      assert.strictEqual(session._tag, "Start")
      assert.deepStrictEqual(yield* doneSince, ["dropped"])
      assert.deepStrictEqual(yield* sessions.find(old.token), Option.none())
    }),
  )
})
