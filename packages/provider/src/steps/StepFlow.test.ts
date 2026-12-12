import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Redacted, Ref, Schema } from "effect"
import { Reply, answer as reply } from "../endpoint/Endpoint.ts"
import { AccountProvider } from "../account/AccountProvider.ts"
import { AccountId, BrowserToken, InteractionId, Scope } from "../identifier/Ids.ts"
import { WebUrl } from "../identifier/Uris.ts"
import {
  InteractionGone,
  Interactions,
  SignInHeld,
  type Shown,
  type Visit,
} from "../interaction/Interactions.ts"
import { Question } from "../interaction/Interaction.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import { ada, callback, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { Checked, Checker, CheckerError } from "./Checker.ts"
import { Answer, Prompt, Step, type StepId } from "./Step.ts"
import { StepFlow, type Asked } from "./StepFlow.ts"

const expiresAt = DateTime.makeUnsafe(600_000)

const branded = clientWith({
  metadata: {
    logo_uri: "https://app.example/logo.png",
    policy_uri: "https://app.example/policy",
    tos_uri: "https://app.example/terms",
  },
})

const shownWith = (
  question: Question,
  request: Partial<Shown["request"]> = {},
  client = clientWith(),
): Shown => ({
  client,
  question,
  details: ["Pay 5"],
  expiresAt,
  request: {
    client: client.id,
    responseType: "code",
    target: { client: client.id, redirectUri: callback, mode: "query" },
    scopes: scopesNamed("openid email"),
    prompts: [],
    ...request,
  },
})

class Seen extends Context.Service<
  Seen,
  {
    readonly shown: Ref.Ref<Option.Option<Shown>>
    readonly ran: Ref.Ref<ReadonlyArray<string>>
    readonly checked: Ref.Ref<number>
    readonly held: Ref.Ref<boolean>
  }
>()("@effect-oidc/provider/steps/test/Seen") {
  static readonly layer = Layer.effect(
    Seen,
    Effect.gen(function* () {
      return Seen.of({
        shown: yield* Ref.make(Option.none<Shown>()),
        ran: yield* Ref.make<ReadonlyArray<string>>([]),
        checked: yield* Ref.make(0),
        held: yield* Ref.make(false),
      })
    }),
  )
}

const Faked = Layer.effect(
  Interactions,
  Effect.gen(function* () {
    const { held, ran, shown } = yield* Seen
    const show = (visit: Visit) =>
      Effect.flatMap(Ref.get(shown), (current) =>
        Option.isSome(current) && Option.isSome(visit.browser)
          ? Effect.succeed(current.value)
          : Effect.fail(new InteractionGone({})),
      )
    const record = (what: string) =>
      Effect.as(
        Ref.update(ran, (all) => [...all, what]),
        reply(Reply.cases.Redirect.make({ location: "/done" })),
      )

    return Interactions.of({
      show,
      signIn: (_, { account }) =>
        Effect.flatMap(Ref.get(held), (isHeld) =>
          isHeld ? Effect.fail(new SignInHeld({ app: "App" })) : record(`signIn ${account}`),
        ),
      keepAccount: () => record("keep"),
      consent: (_, scopes) => record(`consent ${scopes.join(" ")}`),
      deny: () => record("deny"),
    })
  }),
)

const Checking = Layer.effect(
  Checker,
  Effect.gen(function* () {
    const { checked } = yield* Seen

    return Checker.of({
      begin: () => Effect.succeed(Prompt.cases.SignIn.make({ methods: ["password", "passkey"] })),
      answer: Effect.fnUntraced(function* (_, state, given) {
        yield* Ref.update(checked, (count) => count + 1)
        if (Answer.guards.Code(given) && state === "half")
          return Checked.Checked({ verified: { account: ada.id } })
        if (!Answer.guards.Password(given))
          return yield* new CheckerError({ cause: "not a password" })
        const password = Redacted.value(given.password)
        if (password === "right")
          return Checked.Checked({ verified: { account: ada.id, amr: ["pwd"] } })
        if (password === "two")
          return Checked.Pending({
            prompt: Prompt.cases.SecondFactor.make({ methods: ["code"] }),
            state: "half",
          })

        return Checked.Pending({
          prompt: Prompt.cases.SignIn.make({
            methods: ["password"],
            problem: { code: "not_matched", words: "no" },
          }),
          state: null,
        })
      }),
    })
  }),
)

const People = AccountProvider.layerStatic([
  ada,
  { id: AccountId.make("bea"), claims: { preferred_username: "bea" } },
  { id: AccountId.make("odd"), claims: { name: 5 } },
  { id: AccountId.make("bare"), claims: { email: "bare@example.com" } },
])

const Live = StepFlow.layer.pipe(
  Layer.provide([Faked, Checking, People]),
  Layer.provideMerge(Seen.layer),
  Layer.provideMerge(Foundation.layer()),
  Layer.provide(BunCrypto.layer),
)

const askedAt = (name: string): Asked => ({
  visit: {
    interaction: InteractionId.make(name.padEnd(43, "x")),
    browser: Option.some(BrowserToken.make("b".repeat(43))),
    session: Option.none(),
  },
  address: Option.none(),
  agent: "",
})

const showing = Effect.fnUntraced(function* (shown: Shown) {
  const seen = yield* Seen
  yield* Ref.set(seen.shown, Option.some(shown))
  yield* Ref.set(seen.ran, [])
  yield* Ref.set(seen.held, false)
})

const password = (text: string): Answer =>
  Answer.cases.Password.make({
    username: "ada",
    password: Redacted.make(text),
  })

const idOf = (step: Step): StepId => {
  if (Step.isAnyOf(["Continue", "Gone", "Failed"])(step)) throw new Error(`no id on ${step._tag}`)

  return step.id
}

const ran = Effect.flatMap(Seen, ({ ran: all }) => Ref.get(all))

layer(Live)("a sign-in, step by step", (it) => {
  it.effect("asks for a sign-in, with what the app and the request said", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      yield* showing(
        shownWith(
          Question.cases.Login.make({}),
          { uiLocales: "fr  en", loginHint: "ada" },
          branded,
        ),
      )
      const asked = askedAt("first")
      const first = yield* flow.current(asked)
      const again = yield* flow.current(asked)

      assert.deepStrictEqual(
        first,
        Step.cases.SignIn.make({
          id: idOf(first),
          app: {
            name: branded.name,
            logo: WebUrl.make("https://app.example/logo.png"),
            policy: WebUrl.make("https://app.example/policy"),
            terms: WebUrl.make("https://app.example/terms"),
          },
          expiresAt,
          uiLocales: ["fr", "en"],
          methods: ["password", "passkey"],
          reason: "first",
          loginHint: "ada",
        }),
      )
      assert.strictEqual(idOf(again), idOf(first))
    }),
  )

  it.effect("says what did not match, then goes on to finish at the provider, once", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      yield* showing(shownWith(Question.cases.Login.make({})))
      const asked = askedAt("wrong")
      const first = yield* flow.current(asked)
      const wrong = yield* flow.answer(asked, idOf(first), password("nope"))
      const right = yield* flow.answer(asked, idOf(wrong), password("right"))
      const finished = yield* flow.finish(asked.visit)
      const twice = yield* Effect.flip(flow.finish(asked.visit))

      assert.strictEqual(wrong._tag, "SignIn")
      assert.notStrictEqual(idOf(wrong), idOf(first))
      assert.deepStrictEqual(Step.guards.SignIn(wrong) ? wrong.problem : undefined, {
        code: "not_matched",
        words: "no",
      })
      assert.deepStrictEqual(
        right,
        Step.cases.Continue.make({
          location: `${issuer}/interaction/${asked.visit.interaction}/continue`,
        }),
      )
      assert.deepStrictEqual(finished.reply, Reply.cases.Redirect.make({ location: "/done" }))
      assert.deepStrictEqual(yield* ran, [`signIn ${ada.id}`])
      assert.strictEqual(twice._tag, "InteractionGone")
    }),
  )

  it.effect("answers an old step with the one it is on, and does nothing twice", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      const { checked } = yield* Seen
      yield* showing(shownWith(Question.cases.Login.make({})))
      const asked = askedAt("stale")
      const first = yield* flow.current(asked)
      const wrong = yield* flow.answer(asked, idOf(first), password("nope"))
      const before = yield* Ref.get(checked)
      const replayed = yield* flow.answer(asked, idOf(first), password("right"))
      const right = yield* flow.answer(asked, idOf(wrong), password("right"))
      const late = yield* flow.answer(asked, idOf(wrong), password("right"))

      assert.deepStrictEqual(replayed, wrong)
      assert.strictEqual(right._tag, "Continue")
      assert.deepStrictEqual(late, right)
      assert.strictEqual(yield* Ref.get(checked), before + 1)
    }),
  )

  it.effect("asks for a second factor where the checker wants one", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      yield* showing(shownWith(Question.cases.Login.make({})))
      const asked = askedAt("second")
      const first = yield* flow.current(asked)
      const half = yield* flow.answer(asked, idOf(first), password("two"))
      const done = yield* flow.answer(
        asked,
        idOf(half),
        Answer.cases.Code.make({
          code: Redacted.make("123456"),
        }),
      )

      assert.strictEqual(half._tag, "SecondFactor")
      assert.deepStrictEqual(Step.guards.SecondFactor(half) ? half.methods : [], ["code"])
      assert.strictEqual(done._tag, "Continue")
    }),
  )

  it.effect("says why it asks again", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      const reasons = yield* Effect.forEach(
        [
          shownWith(Question.cases.Login.make({}), { prompts: ["login"] }),
          shownWith(Question.cases.Login.make({ current: ada.id }), { maxAge: 60 }),
          shownWith(Question.cases.Login.make({ current: ada.id })),
        ],
        Effect.fnUntraced(function* (shown, index) {
          yield* showing(shown)
          const step = yield* flow.current(askedAt(`reason${index}`))

          return Step.guards.SignIn(step) ? [step.reason, step.again] : []
        }),
      )

      assert.deepStrictEqual(reasons, [
        ["prompt_login", undefined],
        ["max_age", ada.id],
        ["again", ada.id],
      ])
    }),
  )

  it.effect("names the account it asks about, where the account has a name", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      const names = yield* Effect.forEach(
        ["ada", "bea", "odd", "bare", "nobody"],
        Effect.fnUntraced(function* (who, index) {
          yield* showing(shownWith(Question.cases.Account.make({ current: AccountId.make(who) })))
          const step = yield* flow.current(askedAt(`named${index}`))

          return Step.guards.ChooseAccount(step) ? (step.name ?? null) : "not asked"
        }),
      )
      yield* showing(shownWith(Question.cases.Login.make({ current: ada.id })))
      const again = yield* flow.current(askedAt("named-again"))

      assert.deepStrictEqual(names, ["Ada Lovelace", "bea", null, null, null])
      assert.include(again, { again: ada.id, name: "Ada Lovelace" })
    }),
  )

  it.effect("offers to keep the account, or to sign in as another", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      yield* showing(shownWith(Question.cases.Account.make({ current: ada.id })))
      const keeping = askedAt("keep")
      const choose = yield* flow.current(keeping)
      const kept = yield* flow.answer(keeping, idOf(choose), Answer.cases.KeepAccount.make({}))
      yield* flow.finish(keeping.visit)
      const other = askedAt("other")
      const offered = yield* flow.current(other)
      const signIn = yield* flow.answer(other, idOf(offered), Answer.cases.OtherAccount.make({}))

      assert.strictEqual(choose._tag, "ChooseAccount")
      assert.include(choose, { current: ada.id })
      assert.strictEqual(kept._tag, "Continue")
      assert.deepStrictEqual(yield* ran, ["keep"])
      assert.strictEqual(signIn._tag, "SignIn")
    }),
  )

  it.effect("is over when what it asks changed under it, or another finished it first", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      const asked = askedAt("changed")
      yield* showing(shownWith(Question.cases.Account.make({ current: ada.id })))
      yield* flow.current(asked)
      yield* showing(shownWith(Question.cases.Login.make({})))
      const changed = yield* flow.current(asked)
      const racing = askedAt("racing")
      const step = yield* flow.current(racing)
      yield* flow.answer(racing, idOf(step), Answer.cases.Deny.make({}))
      const lost = yield* Effect.flip(Failing.during("lost", flow.finish(racing.visit)))

      assert.deepStrictEqual(changed, Step.cases.Gone.make({}))
      assert.strictEqual(lost._tag, "InteractionGone")
      assert.deepStrictEqual(yield* ran, [])
    }),
  )

  it.effect("starts a sign-in again when an account is kept where none is asked", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      yield* showing(shownWith(Question.cases.Login.make({})))
      const asked = askedAt("keepless")
      const first = yield* flow.current(asked)
      const again = yield* flow.answer(asked, idOf(first), Answer.cases.KeepAccount.make({}))
      const consent = yield* flow.answer(
        asked,
        idOf(again),
        Answer.cases.Consent.make({ scopes: [] }),
      )

      assert.strictEqual(again._tag, "SignIn")
      assert.notStrictEqual(idOf(again), idOf(first))
      assert.deepStrictEqual(consent, again)
    }),
  )

  it.effect("asks for consent, and keeps only real scopes of those given", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      const unbranded = clientWith({ metadata: { logo_uri: "not an address" } })
      yield* showing(shownWith(Question.cases.Consent.make({ account: ada.id }), {}, unbranded))
      const asked = askedAt("consent")
      const step = yield* flow.current(asked)
      const ignored = yield* flow.answer(asked, idOf(step), password("right"))
      const given = yield* flow.answer(
        asked,
        idOf(step),
        Answer.cases.Consent.make({ scopes: ["openid", "not a scope"] }),
      )
      yield* flow.finish(asked.visit)

      assert.deepStrictEqual(
        step,
        Step.cases.Consent.make({
          id: idOf(step),
          app: { name: clientWith().name },
          expiresAt,
          uiLocales: [],
          account: ada.id,
          name: "Ada Lovelace",
          scopes: [Scope.make("openid"), Scope.make("email")],
          details: ["Pay 5"],
        }),
      )
      assert.deepStrictEqual(ignored, step)
      assert.strictEqual(given._tag, "Continue")
      assert.deepStrictEqual(yield* ran, ["consent openid"])
    }),
  )

  it.effect("can be declined at any step", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      yield* showing(shownWith(Question.cases.Login.make({})))
      const asked = askedAt("deny")
      const step = yield* flow.current(asked)
      yield* flow.answer(asked, idOf(step), Answer.cases.Deny.make({}))
      yield* flow.finish(asked.visit)

      assert.deepStrictEqual(yield* ran, ["deny"])
    }),
  )

  it.effect("finishes nothing that was not decided, and passes on a held sign-in", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      const { held } = yield* Seen
      yield* showing(shownWith(Question.cases.Login.make({})))
      const asked = askedAt("held")
      const undecided = yield* Effect.flip(flow.finish(asked.visit))
      const step = yield* flow.current(asked)
      yield* flow.answer(asked, idOf(step), password("right"))
      yield* Ref.set(held, true)
      const waiting = yield* Effect.flip(flow.finish(asked.visit))

      assert.strictEqual(undecided._tag, "InteractionGone")
      assert.strictEqual(waiting._tag, "SignInHeld")
    }),
  )

  it.effect("is gone for another browser, and unavailable when the checker fails", () =>
    Effect.gen(function* () {
      const flow = yield* StepFlow
      yield* showing(shownWith(Question.cases.Login.make({})))
      const asked = askedAt("broken")
      const stranger = { ...asked, visit: { ...asked.visit, browser: Option.none() } }
      const gone = yield* Effect.flip(flow.current(stranger))
      const step = yield* flow.current(asked)
      const failed = yield* Effect.flip(
        flow.answer(asked, idOf(step), Answer.cases.Recovery.make({ code: Redacted.make("x") })),
      )

      assert.strictEqual(gone._tag, "InteractionGone")
      assert.strictEqual(failed._tag, "StepsUnavailable")
    }),
  )
})

describe("a step", () => {
  layer(Live)("as JSON", (it) => {
    it.effect("is what the schema says, for a front end to switch over", () =>
      Effect.gen(function* () {
        const flow = yield* StepFlow
        yield* showing(shownWith(Question.cases.Login.make({})))
        const step = yield* flow.current(askedAt("json"))
        const json = yield* Schema.encodeEffect(Schema.toCodecJson(Step))(step)
        const back = yield* Schema.decodeEffect(Schema.toCodecJson(Step))(json)

        assert.deepStrictEqual(back, step)
        assert.include(JSON.stringify(json), '"expiresAt":"1970-01-01T00:10:00.000Z"')
      }),
    )
  })
})
