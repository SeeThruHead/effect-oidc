import { BunCrypto } from "@effect/platform-bun"
import { assert, it as unit, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import type { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import * as Features from "../feature/Features.ts"
import { AccountId, BrowserToken, SecretHash } from "../identifier/Ids.ts"
import { SignInHolders, type Taken } from "../interaction/SignInHolders.ts"
import { decide } from "../rule/Rule.ts"
import type { Session } from "../session/Sessions.ts"
import { Records } from "../storage/Records.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "../testing/Failing.ts"
import * as Installed from "../testing/Installed.ts"
import { ada, aSession, callback, clientWith, scopesNamed } from "../testing/Samples.ts"
import * as HeldPolicy from "./HeldPolicy.ts"
import { HeldSignIn } from "./HeldSignIn.ts"

const Live = HeldSignIn.layer.pipe(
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

  return yield* take({ browser, request, session })
})

const itsOwn: Option.Option<Taken> = Option.some({ signIn, isItsOwn: true })

const anothers: Option.Option<Taken> = Option.some({ signIn, isItsOwn: false })

layer(Live)("a held sign-in", (it) => {
  it.effect("is taken once, however many ask at once", () =>
    Effect.gen(function* () {
      const browser = yield* held("once")
      const all = yield* Effect.forEach(Array.from({ length: 20 }), () => taken(browser), {
        concurrency: "unbounded",
      })

      assert.deepStrictEqual(all.filter(Option.isSome), [itsOwn])
      assert.deepStrictEqual(yield* taken(browser), Option.none())
    }),
  )

  it.effect("is its own browser's, until it is dropped", () =>
    Effect.gen(function* () {
      const { drop } = yield* holder
      const browser = yield* held("mine")
      const other = yield* taken(BrowserToken.make("b".repeat(43)))
      yield* drop(browser)

      assert.deepStrictEqual([other, yield* taken(browser)], [Option.none(), Option.none()])
    }),
  )

  it.effect("lasts five minutes", () =>
    Effect.gen(function* () {
      const browser = yield* held("long")
      const other = yield* held("longer")
      yield* TestClock.adjust("299 seconds")
      const almost = yield* taken(browser)
      yield* TestClock.adjust("1 second")

      assert.deepStrictEqual([almost, yield* taken(other)], [itsOwn, Option.none()])
    }),
  )

  it.effect("answers a request for a new sign-in only when that is its own", () =>
    Effect.gen(function* () {
      const browser = yield* held("again", requestWith({ prompts: ["login"] }))
      const refused = yield* taken(browser, another)
      const own = yield* taken(browser, requestWith({ prompts: ["login"] }))
      const second = yield* held("plain")
      const plain = yield* taken(second, requestWith({ nonce: "n" }))

      assert.deepStrictEqual([refused, own, plain], [Option.none(), itsOwn, anothers])
    }),
  )

  it.effect("stays when nothing may be asked", () =>
    Effect.gen(function* () {
      const browser = yield* held("quiet")
      const silent = yield* taken(browser, requestWith({ prompts: ["none"] }))

      assert.deepStrictEqual([silent, yield* taken(browser)], [Option.none(), itsOwn])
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
        [Option.none(), Option.none(), Option.none(), Option.none(), itsOwn],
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
      yield* records.purge(DateTime.add(now, { minutes: 5 }))
      const key = yield* secrets.hash(browser)

      assert.deepStrictEqual(fresh, itsOwn)
      assert.deepStrictEqual(yield* records.find({ table: "held-sign-ins", key }), Option.none())
    }),
  )

  it.effect("is unavailable while its records are down", () =>
    Effect.gen(function* () {
      const { drop } = yield* holder
      const browser = yield* held("down")
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("insert held-sign-ins", held("down"))),
        Effect.flip(Failing.during("find held-sign-ins", taken(browser))),
        Effect.flip(Failing.during("remove held-sign-ins", drop(browser))),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "HolderUnavailable"))
    }),
  )
})

unit("what becomes of one is said for each case", () => {
  const facts = {
    taken: false,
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
    { ...facts, now: 2 },
    { ...facts, signedIn: true, otherAccount: true, isItsOwn: true },
    { ...facts, signedIn: true },
    { ...facts, promptNone: true, isItsOwn: true },
    { ...facts, promptLogin: true },
    { ...facts, promptLogin: true, isItsOwn: true },
  ].map((each) => decide(HeldPolicy.take, each).outcome)

  assert.deepStrictEqual(outcomes, [
    "Taken",
    "Gone",
    "Gone",
    "Superseded",
    "Superseded",
    "Kept",
    "Kept",
    "Taken",
  ])
})
