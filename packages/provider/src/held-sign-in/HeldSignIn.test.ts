import { BunCrypto } from "@effect/platform-bun"
import { assert, it as unit, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Ref } from "effect"
import { TestClock } from "effect/testing"
import type { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import * as Features from "../feature/Features.ts"
import { Endings } from "../account/Endings.ts"
import { Subjects } from "../account/Subjects.ts"
import { AccountId, BrowserToken, SecretHash, Subject } from "../identifier/Ids.ts"
import { Found, SignInHolders, type Taken } from "../interaction/SignInHolders.ts"
import { decide } from "../rule/Rule.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Sessions, type Session } from "../session/Sessions.ts"
import { Records } from "../storage/Records.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "../testing/Failing.ts"
import * as Installed from "../testing/Installed.ts"
import { aSession, ada, callback, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import * as HeldPolicy from "./HeldPolicy.ts"
import { HeldSignIn } from "./HeldSignIn.ts"

class Meanwhile extends Context.Service<Meanwhile, Ref.Ref<Effect.Effect<void>>>()(
  "@effect-oidc/provider/held-sign-in/test/Meanwhile",
) {
  static readonly layer = Layer.effect(Meanwhile, Ref.make<Effect.Effect<void>>(Effect.void))
}

const Slow = Layer.effect(
  Subjects,
  Effect.map(Meanwhile, (meanwhile) =>
    Subjects.of({
      types: ["public"],
      of: (_, account) =>
        Ref.getAndSet(meanwhile, Effect.void).pipe(
          Effect.flatten,
          Effect.as(Subject.make(account)),
        ),
    }),
  ),
)

const Live = Layer.mergeAll(HeldSignIn.layer, Endings.layer).pipe(
  Layer.provide(Slow),
  Layer.provideMerge(Meanwhile.layer),
  Layer.provideMerge(Sessions.layer),
  Layer.provide(ProviderConfig.layer({ issuer })),
  Layer.provideMerge(Features.Features.layer),
  Layer.provideMerge(Secrets.layer),
  Layer.provideMerge(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provide(BunCrypto.layer),
)

const requestWith = (changes: Partial<AuthorizationRequest> = {}): AuthorizationRequest => ({
  client: clientWith().id,
  responseType: "code",
  target: { client: clientWith().id, redirectUri: callback, mode: "query", state: "s" },
  scopes: scopesNamed("openid"),
  prompts: [],
  ...changes,
})

const signIn = { account: ada.id, at: DateTime.makeUnsafe(0), asOf: 0 }

const sessionOf = (account = ada.id): Option.Option<Session> =>
  Option.some({
    id: aSession,
    token: SecretHash.make("t".repeat(43)),
    signIn: { ...signIn, account },
    expiresAt: DateTime.makeUnsafe(1),
  })

const another = requestWith({ prompts: ["login"], nonce: "another" })

const holder = Installed.entry(SignInHolders, "held")

const held = Effect.fnUntraced(function* (name: string, request = requestWith()) {
  const { hold } = yield* holder
  const browser = BrowserToken.make(name.padEnd(43, "a"))
  yield* hold({ browser, request, signIn })

  return browser
})

const taken = Effect.fnUntraced(function* (
  browser: BrowserToken,
  request = requestWith(),
  session: Option.Option<Session> = Option.none(),
) {
  const { take } = yield* holder
  const found = yield* take({ client: clientWith(), browser, request, session })

  return shown(found)
})

type Shown = Exclude<Found, Taken> | Omit<Taken, "confirm">

const shown = (found: Found): Shown => {
  if (!Found.$is("Taken")(found)) return found
  const { confirm: _, ...rest } = found

  return rest
}

const takenAs = (holding: Omit<Taken, "_tag" | "confirm">) =>
  shown(Found.Taken({ ...holding, confirm: () => Effect.succeed(true) }))

const itsOwn = takenAs({ signIn, isItsOwn: true })

const anothers = takenAs({ signIn, isItsOwn: false })

const nothing = Found.Nothing()

layer(Live)("a held sign-in", (it) => {
  it.effect("is taken once, however many ask at once", () =>
    Effect.gen(function* () {
      const browser = yield* held("once")
      const all = yield* Effect.forEach(Array.from({ length: 20 }), () => taken(browser), {
        concurrency: "unbounded",
      })

      assert.deepStrictEqual(
        all.filter(({ _tag }) => _tag === "Taken"),
        [itsOwn],
      )
      assert.deepStrictEqual(yield* taken(browser), nothing)
    }),
  )

  it.effect("is its own browser's, until it is dropped", () =>
    Effect.gen(function* () {
      const { drop } = yield* holder
      const browser = yield* held("mine")
      const unknown = BrowserToken.make("b".repeat(43))
      const other = yield* taken(unknown)
      const left = yield* drop(unknown)
      yield* drop(browser)

      assert.deepStrictEqual(left, Option.none())

      assert.deepStrictEqual([other, yield* taken(browser)], [nothing, nothing])
    }),
  )

  it.effect("lasts two minutes", () =>
    Effect.gen(function* () {
      const browser = yield* held("long")
      const other = yield* held("longer")
      yield* TestClock.adjust("119 seconds")
      const almost = yield* taken(browser)
      yield* TestClock.adjust("1 second")

      assert.deepStrictEqual([almost, yield* taken(other)], [itsOwn, nothing])
    }),
  )

  it.effect("answers a request for a new sign-in only when that is its own", () =>
    Effect.gen(function* () {
      const browser = yield* held("again", requestWith({ prompts: ["login"] }))
      const refused = yield* taken(browser, another)
      const own = yield* taken(browser, requestWith({ prompts: ["login"] }))
      const second = yield* held("plain")
      const plain = yield* taken(second, requestWith({ nonce: "n" }))

      assert.deepStrictEqual([refused, own, plain], [nothing, itsOwn, anothers])
    }),
  )

  it.effect("stays when nothing may be asked", () =>
    Effect.gen(function* () {
      const browser = yield* held("quiet")
      const silent = yield* taken(browser, requestWith({ prompts: ["none"] }))

      assert.deepStrictEqual([silent, yield* taken(browser)], [nothing, itsOwn])
    }),
  )

  it.effect(
    "is contested, and stays, when nothing may be asked and someone else is signed in",
    () =>
      Effect.gen(function* () {
        const browser = yield* held("contested")
        const eve = sessionOf(AccountId.make("eve"))
        const silent = yield* taken(browser, requestWith({ prompts: ["none"] }), eve)
        const same = yield* taken(browser, requestWith({ prompts: ["none"] }), sessionOf())

        assert.deepStrictEqual([silent, same], [Found.Contested(), nothing])
        assert.deepStrictEqual(yield* taken(browser), itsOwn)
      }),
  )

  it.effect("is not for a request about someone else, or that may be", () =>
    Effect.gen(function* () {
      const browser = yield* held("hinted", requestWith({ loginHint: "ada" }))
      const eve = Subject.make("eve")
      const about = yield* taken(browser, requestWith({ subject: eve }))
      const hinted = yield* taken(browser, requestWith({ loginHint: "eve" }))
      const same = yield* taken(
        browser,
        requestWith({ loginHint: "ada", subject: Subject.make("ada") }),
      )
      const unhinted = yield* held("unhinted")
      const given = yield* taken(unhinted, requestWith({ loginHint: "ada" }))

      assert.deepStrictEqual([about, hinted, same, given], [nothing, nothing, anothers, nothing])
    }),
  )

  it.effect("gives way to who is signed in, but to renew their own sign-in", () =>
    Effect.gen(function* () {
      const eve = sessionOf(AccountId.make("eve"))
      const first = yield* held("eve")
      const other = yield* taken(first, requestWith(), eve)
      const gone = yield* taken(first)
      const second = yield* held("same")
      const elsewhere = yield* taken(second, another, sessionOf())
      const third = yield* held("renewed")
      const own = yield* taken(third, requestWith(), sessionOf())

      assert.deepStrictEqual(
        [other, gone, elsewhere, yield* taken(second), own],
        [nothing, nothing, nothing, nothing, itsOwn],
      )
    }),
  )

  it.effect("is replaced by a newer one, and kept no longer than it lasts", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const secrets = yield* Secrets
      const browser = yield* held("newer")
      yield* taken(browser)
      yield* held("newer", another)
      const fresh = yield* taken(browser, another)
      const now = yield* DateTime.now
      yield* records.purge(DateTime.add(now, { minutes: 2 }))
      const key = yield* secrets.hash(browser)

      assert.deepStrictEqual(fresh, itsOwn)
      assert.deepStrictEqual(yield* records.find({ table: "held-sign-ins", key }), Option.none())
    }),
  )

  const takenFor = Effect.fnUntraced(function* (browser: BrowserToken) {
    const { take } = yield* holder
    const found = yield* take({
      client: clientWith(),
      browser,
      request: requestWith(),
      session: Option.none(),
    })

    return yield* Effect.fromOption(Found.$is("Taken")(found) ? Option.some(found) : Option.none())
  })

  it.effect("that started a session gives it up when it is dropped", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const { drop } = yield* holder
      const browser = yield* held("started")
      const { confirm, signIn: own } = yield* takenFor(browser)
      const { session } = yield* sessions.start(own)
      yield* sessions.start(own)
      const isConfirmed = yield* confirm(session)

      assert.isTrue(isConfirmed)
      assert.deepStrictEqual(yield* drop(browser), Option.some(session))
    }),
  )

  it.effect("starts none once it was dropped, or replaced by a newer one", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const { drop } = yield* holder
      const browser = yield* held("late")
      const first = yield* takenFor(browser)
      const nobody = yield* drop(browser)
      const { session } = yield* sessions.start(first.signIn)
      const afterDrop = yield* first.confirm(session)
      yield* held("late")
      const second = yield* takenFor(browser)
      yield* held("late")
      const afterNewer = yield* second.confirm(session)

      assert.deepStrictEqual([afterDrop, afterNewer], [false, false])
      assert.deepStrictEqual([nobody, yield* drop(browser)], [Option.none(), Option.none()])
    }),
  )

  it.effect("is unavailable while its records are down", () =>
    Effect.gen(function* () {
      const { drop } = yield* holder
      const browser = yield* held("down")
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("insert held-sign-ins", held("down"))),
        Effect.flip(Failing.during("find held-sign-ins", taken(browser))),
        Effect.flip(Failing.during("find held-sign-ins", drop(browser))),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "HolderUnavailable"))
    }),
  )

  it.effect("is gone when everything of its account has ended, and contests nothing", () =>
    Effect.gen(function* () {
      const endings = yield* Endings
      const browser = yield* held("ended")
      const eve = sessionOf(AccountId.make("eve"))
      yield* endings.endAccount(ada.id)
      const silent = yield* taken(browser, requestWith({ prompts: ["none"] }), eve)

      assert.deepStrictEqual([silent, yield* taken(browser)], [nothing, nothing])
    }),
  )

  it.effect("is not taken by one who looked at another before it was replaced", () =>
    Effect.gen(function* () {
      const { drop, hold } = yield* holder
      const meanwhile = yield* Meanwhile
      const browser = yield* held("replaced")
      const fresh = { ...signIn, account: AccountId.make("bob") }
      const replacing = hold({ browser, request: requestWith(), signIn: fresh })
      yield* Ref.set(meanwhile, Effect.orDie(replacing))
      const late = yield* taken(browser)
      const now = yield* taken(browser)
      const other = yield* held("dropped")
      yield* Ref.set(meanwhile, Effect.asVoid(Effect.orDie(drop(other))))
      const dropped = yield* taken(other)
      const third = yield* held("purged")
      const records = yield* Records
      const purging = records.purge(DateTime.makeUnsafe(8_640_000_000_000))
      yield* Ref.set(meanwhile, Effect.asVoid(Effect.orDie(purging)))
      const purged = yield* taken(third)

      assert.deepStrictEqual([late, dropped, purged], [nothing, nothing, nothing])
      assert.deepStrictEqual(now, takenAs({ signIn: fresh, isItsOwn: true }))
    }),
  )
})

unit("what becomes of one is said for each case", () => {
  const facts = {
    taken: false,
    dropped: false,
    ended: false,
    otherHint: false,
    now: 1,
    expiresAt: 2,
    isItsOwn: false,
    promptNone: false,
    promptLogin: false,
    signedIn: false,
    otherAccount: false,
  }
  const outcomes = [
    facts,
    { ...facts, taken: true },
    { ...facts, dropped: true },
    { ...facts, now: 2 },
    { ...facts, signedIn: true, otherAccount: true, isItsOwn: true },
    { ...facts, signedIn: true },
    { ...facts, promptNone: true, isItsOwn: true },
    { ...facts, promptLogin: true },
    { ...facts, ended: true },
    { ...facts, otherHint: true, isItsOwn: true },
    { ...facts, promptNone: true, signedIn: true, otherAccount: true },
    { ...facts, promptNone: true, signedIn: true },
    { ...facts, promptLogin: true, isItsOwn: true },
  ].map((each) => decide(HeldPolicy.take, each).outcome)

  assert.deepStrictEqual(outcomes, [
    "Taken",
    "Gone",
    "Gone",
    "Gone",
    "Superseded",
    "Superseded",
    "Kept",
    "Kept",
    "Gone",
    "Kept",
    "Contested",
    "Kept",
    "Taken",
  ])
})
