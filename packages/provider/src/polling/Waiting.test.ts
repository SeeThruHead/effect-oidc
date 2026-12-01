import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option, Schema } from "effect"
import { TestClock } from "effect/testing"
import { ClientId, SecretHash } from "../identifier/Ids.ts"
import { decide } from "../rule/Rule.ts"
import { Records } from "../storage/Records.ts"
import * as Failing from "../testing/Failing.ts"
import * as Issuing from "../testing/Issuing.ts"
import { aSession, clientWith, presentedWith, scopesNamed } from "../testing/Samples.ts"
import { Grants } from "../grant/Grants.ts"
import * as Polling from "./Polling.ts"
import * as PollingLifecycle from "./PollingLifecycle.ts"
import * as Waiting from "./Waiting.ts"

const Live = Issuing.layer().pipe(Layer.provide(BunCrypto.layer))

const web = ClientId.make("web")

const key = SecretHash.make("k".repeat(43))

const waitingWith = (changes: Partial<Waiting.Waiting> = {}): Waiting.Waiting => ({
  key,
  client: web,
  scopes: scopesNamed("openid"),
  extensions: {},
  expiresAt: DateTime.makeUnsafe(600_000),
  ...Waiting.unanswered,
  ...changes,
})

const started = Effect.fnUntraced(function* (name: string, changes: Partial<Waiting.Waiting> = {}) {
  yield* TestClock.setTime(0)
  const waiting = yield* Waiting.make(name)
  yield* waiting.insert(waitingWith(changes))

  return waiting
})

const polled = (waiting: Effect.Success<ReturnType<typeof started>>, client = web) =>
  Effect.flatMap(waiting.approved(key, client), (seen) => waiting.poll(key, client, seen))

layer(Live)("something that is waited for", (test) => {
  test.effect("is pending until it is approved, and then redeemed once", () =>
    Effect.gen(function* () {
      const waiting = yield* started("once")
      const grant = yield* Issuing.opened("openid")
      const pending = yield* polled(waiting)
      const won = yield* waiting.approve(key, grant)
      const seen = yield* waiting.approved(key, web)
      yield* TestClock.adjust("5 seconds")
      const redeemed = yield* polled(waiting)
      yield* TestClock.adjust("5 seconds")
      const again = yield* polled(waiting)

      assert.deepStrictEqual([pending, redeemed, again], ["Pending", "Redeemed", "Unknown"])
      assert.deepStrictEqual(
        Option.map(won, (each) => each.grant),
        Option.some(grant.id),
      )
      assert.deepStrictEqual(seen, Option.some(grant.id))
      assert.deepStrictEqual(yield* waiting.approved(key, web), Option.none())
    }),
  )

  test.effect("is denied, and stays so", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const waiting = yield* started("denied")
      const grant = yield* Issuing.opened("openid")
      const denied = yield* waiting.deny(key)
      const again = yield* waiting.deny(key)
      const late = yield* waiting.approve(key, grant)
      const outcome = yield* polled(waiting)
      const ended = yield* Effect.flip(grants.active(grant.id))

      assert.isTrue(Option.isSome(denied))
      assert.deepStrictEqual([again, late], [Option.none(), Option.none()])
      assert.strictEqual(outcome, "Denied")
      assert.deepInclude(ended, { reason: "Revoked" })
    }),
  )

  test.effect("is approved by one, and the grant of the other is ended", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const waiting = yield* started("raced")
      const one = yield* Issuing.opened("openid")
      const two = yield* Issuing.opened("openid")
      const first = yield* waiting.approve(key, one)
      const second = yield* waiting.approve(key, two)
      const isOneActive = yield* Effect.isSuccess(grants.active(one.id))
      const isTwoActive = yield* Effect.isSuccess(grants.active(two.id))

      assert.deepStrictEqual([first, second].map(Option.isSome), [true, false])
      assert.deepStrictEqual([isOneActive, isTwoActive], [true, false])
    }),
  )

  test.effect("is only for the app that asked", () =>
    Effect.gen(function* () {
      const other = ClientId.make("other")
      const waiting = yield* started("others")
      yield* waiting.approve(key, yield* Issuing.opened("openid"))

      assert.deepStrictEqual(yield* waiting.approved(key, other), Option.none())
      assert.strictEqual(yield* polled(waiting, other), "Unknown")
      assert.strictEqual(yield* polled(waiting), "Redeemed")
    }),
  )

  test.effect("that nobody asked for is unknown", () =>
    Effect.gen(function* () {
      const waiting = yield* Waiting.make("none")
      const grant = yield* Issuing.opened("openid")

      assert.strictEqual(yield* polled(waiting), "Unknown")
      assert.deepStrictEqual(yield* waiting.approve(key, grant), Option.none())
      assert.deepStrictEqual(yield* waiting.deny(key), Option.none())
      assert.deepStrictEqual(yield* waiting.open(key), Option.none())
      assert.isFalse(yield* waiting.isUnanswered(key))
    }),
  )

  test.effect("must be polled slowly, and slower each time it was not", () =>
    Effect.gen(function* () {
      const waiting = yield* started("hasty")
      const first = yield* polled(waiting)
      const tooSoon = yield* polled(waiting)
      yield* TestClock.adjust("9 seconds")
      const stillTooSoon = yield* polled(waiting)
      yield* TestClock.adjust("14 seconds")
      const almost = yield* polled(waiting)
      yield* TestClock.adjust("30 seconds")
      const then = yield* polled(waiting)

      assert.deepStrictEqual(
        [first, tooSoon, stillTooSoon, almost, then],
        ["Pending", "TooSoon", "TooSoon", "TooSoon", "Pending"],
      )
    }),
  )

  test.effect("is remembered for five minutes after, so that asking late is told why", () =>
    Effect.gen(function* () {
      const records = yield* Records
      yield* started("remembered")
      const at = (seconds: number) => records.purge(DateTime.makeUnsafe(seconds * 1000))
      yield* at(0)
      const early = yield* Effect.map(at(899), () => records.find({ table: "remembered", key }))
      const isThere = Option.isSome(yield* early)
      yield* at(900)
      const gone = yield* records.find({ table: "remembered", key })

      assert.isTrue(isThere)
      assert.deepStrictEqual(gone, Option.none())
    }),
  )

  test.effect("runs out, and then nobody can answer it", () =>
    Effect.gen(function* () {
      const waiting = yield* started("late")
      const isOpen = Option.isSome(yield* waiting.open(key))
      yield* TestClock.adjust("10 minutes")
      const outcome = yield* polled(waiting)
      const approved = yield* waiting.approve(key, yield* Issuing.opened("openid"))
      const denied = yield* waiting.deny(key)

      assert.isTrue(isOpen)
      assert.strictEqual(outcome, "Expired")
      assert.deepStrictEqual([approved, denied], [Option.none(), Option.none()])
      assert.deepStrictEqual(yield* waiting.open(key), Option.none())
      assert.isTrue(yield* waiting.isUnanswered(key))
    }),
  )

  test.effect("is open and unanswered until it is answered", () =>
    Effect.gen(function* () {
      const approving = yield* started("approving")
      const denying = yield* started("denying")
      const before = yield* approving.isUnanswered(key)
      yield* approving.approve(key, yield* Issuing.opened("openid"))
      yield* denying.deny(key)
      const after = yield* Effect.all([
        approving.isUnanswered(key),
        denying.isUnanswered(key),
        Effect.map(approving.open(key), Option.isSome),
        Effect.map(denying.open(key), Option.isSome),
      ])

      assert.isTrue(before)
      assert.deepStrictEqual(after, [false, false, false, false])
    }),
  )

  test.effect("that is told of its answer may be polled at once", () =>
    Effect.gen(function* () {
      const notice = { id: "i", token: "t", mode: "ping" as const }
      const told = yield* started("told", { notice })
      const untold = yield* started("untold")
      yield* polled(told)
      yield* polled(untold)
      yield* told.approve(key, yield* Issuing.opened("openid"))
      yield* untold.approve(key, yield* Issuing.opened("openid"))

      assert.strictEqual(yield* polled(told), "Redeemed")
      assert.strictEqual(yield* polled(untold), "TooSoon")
    }),
  )
})

layer(Live)("what is polled for", (test) => {
  const asking = Effect.fnUntraced(function* (
    outcome: Polling.Outcome,
    changes: Partial<Polling.Asked> = {},
  ) {
    const exchange = yield* Polling.makeExchange
    const grant = yield* Issuing.opened("openid email", { session: aSession })

    return yield* exchange({
      client: clientWith(),
      presented: presentedWith({}, { proofs: { key: "k" } }),
      seen: Option.some(grant.id),
      poll: Effect.succeed(outcome),
      ...changes,
    })
  })

  test.effect("is given once it is approved", () =>
    Effect.gen(function* () {
      const response = yield* asking("Redeemed")

      assert.deepInclude(response, { token_type: "DPoP", by: "k" })
      assert.deepStrictEqual(response.scope, scopesNamed("openid email"))
      assert.property(response, "id_token")
    }),
  )

  test.effect("is given with what is pushed beside it", () =>
    Effect.gen(function* () {
      const { id_token = "" } = yield* asking("Redeemed", { pushedWith: { pushed: "yes" } })
      const claims = yield* Schema.decodeEffect(Schema.StringFromBase64Url)(
        id_token.split(".")[1] ?? "",
      )

      assert.include(claims, '"pushed":"yes"')
    }),
  )

  test.effect.each([
    ["Pending", "AuthorizationPending"],
    ["TooSoon", "SlowDown"],
    ["Denied", "AccessDenied"],
    ["Expired", "ExpiredToken"],
    ["Unknown", "InvalidGrant"],
  ] as const)(
    "is refused when it is %s",
    Effect.fn(function* ([outcome, expected]) {
      const error = yield* Effect.flip(asking(outcome))

      assert.strictEqual(error._tag, expected)
    }),
  )

  test.effect("is refused when no grant was seen, or it has ended", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const grant = yield* Issuing.opened("openid")
      yield* grants.revoke(grant.id)
      const errors = yield* Effect.all([
        Effect.flip(asking("Redeemed", { seen: Option.none() })),
        Effect.flip(asking("Redeemed", { seen: Option.some(grant.id) })),
        Effect.flip(Failing.during("accounts", asking("Redeemed"))),
        Effect.flip(Failing.during("account gone", asking("Redeemed"))),
      ])

      assert.deepStrictEqual(
        errors.map(({ _tag }) => _tag),
        ["InvalidGrant", "InvalidGrant", "ServerError", "InvalidGrant"],
      )
    }),
  )

  test.effect("is planned before it is redeemed, so a refusal uses nothing up", () =>
    Effect.gen(function* () {
      const presented = presentedWith({}, { proofs: { key: "refused" } })
      const error = yield* Effect.flip(
        asking("Redeemed", { presented, poll: Effect.die("it was polled") }),
      )

      assert.deepInclude(error, { description: "a rule refused it" })
    }),
  )
})

describe("the rules of polling", () => {
  const facts: PollingLifecycle.PollFacts = {
    approved: true,
    denied: false,
    redeemed: false,
    interval: 5,
    nextPollAt: 0,
    expiresAt: 100,
    deviceClient: "web",
    client: "web",
    now: 10,
    nextIfPolled: 15,
  }

  const Any = Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 200 }))

  it.prop(
    "redeem only what is approved, not denied, in time and not too soon",
    [Schema.Boolean, Schema.Boolean, Any, Any],
    ([approved, denied, now, nextPollAt]) => {
      const { facts: after, outcome } = decide(PollingLifecycle.poll, {
        ...facts,
        approved,
        denied,
        now,
        nextPollAt,
      })
      const isRedeemed = approved && !denied && now < 100 && now >= nextPollAt

      assert.strictEqual(outcome === "Redeemed", isRedeemed)
      assert.strictEqual(after.redeemed, isRedeemed)
    },
  )

  it("approve and deny once, in time", () => {
    const waiting = { ...facts, approved: false }
    const approved = decide(PollingLifecycle.approve, waiting)
    const denied = decide(PollingLifecycle.deny, waiting)
    const late = decide(PollingLifecycle.approve, { ...waiting, now: 100 })
    const again = decide(PollingLifecycle.approve, approved.facts)

    assert.deepStrictEqual([approved.outcome, approved.facts.approved], ["Approved", true])
    assert.deepStrictEqual([denied.outcome, denied.facts.denied], ["Denied", true])
    assert.deepStrictEqual([late.outcome, again.outcome], ["Expired", "Answered"])
  })

  it("never redeem twice, or for another", () => {
    const used = decide(PollingLifecycle.poll, { ...facts, redeemed: true })
    const other = decide(PollingLifecycle.poll, { ...facts, client: "other" })

    assert.deepStrictEqual([used.outcome, other.outcome], ["Used", "WrongClient"])
  })

  it("ask for five seconds more after each poll that was too soon", () => {
    const { facts: after } = decide(PollingLifecycle.poll, { ...facts, nextPollAt: 11 })

    assert.deepInclude(after, { interval: 10, nextPollAt: 20 })
  })
})
