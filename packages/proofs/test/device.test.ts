import type { Decision } from "@effect-oidc/provider/rule/Rule"
import { approve, deny, poll } from "@effect-oidc/provider/polling/PollingLifecycle"
import { assert, layer } from "@effect/vitest"
import { Effect } from "effect"
import { atLeast, both, implies, instantiate, negate, same, type Instance } from "../src/Smt.ts"
import { Solver } from "../src/Solver.ts"

const state = [
  "approved",
  "denied",
  "redeemed",
  "interval",
  "nextPollAt",
  "expiresAt",
  "deviceClient",
] as const

const after = (instance: Instance<never>) =>
  Object.fromEntries(state.map((name) => [name, instance.next(name)]))

const proved = Effect.fn(function* (
  instances: ReadonlyArray<Pick<Instance<never>, "declarations">>,
  claim: string,
) {
  const solver = yield* Solver

  assert.isTrue(yield* solver.proves(instances, claim))
})

const outcomesOf = <Outcome extends string>(decision: Decision<Outcome>) => [
  ...decision.clauses.map((clause) => clause.outcome),
  decision.otherwise,
]

layer(Solver.layer)("a device, for every state and input", (it) => {
  const first = instantiate(poll, "first")
  const second = instantiate(poll, "second", after(first))

  it.effect("is redeemed at most once", () =>
    proved([first, second], implies(first.is("Redeemed"), negate(second.is("Redeemed")))),
  )

  it.effect("is redeemed only when approved, not denied, in time, by its own client", () =>
    proved(
      [first],
      implies(
        first.is("Redeemed"),
        both(
          first.fact("approved"),
          negate(first.fact("denied")),
          negate(atLeast(first.fact("now"), first.fact("expiresAt"))),
          same(first.fact("deviceClient"), first.fact("client")),
        ),
      ),
    ),
  )

  it.effect("is not changed by another client's polls", () =>
    proved(
      [first],
      implies(
        negate(same(first.fact("deviceClient"), first.fact("client"))),
        both(...state.map((name) => same(first.next(name), first.fact(name)))),
      ),
    ),
  )

  it.effect("is answered at most once, and an answer cannot be turned round", () => {
    const yes = instantiate(approve, "yes")
    const thenNo = instantiate(deny, "then-no", after(yes))
    const no = instantiate(deny, "no")
    const thenYes = instantiate(approve, "then-yes", after(no))

    return proved(
      [yes, thenNo, no, thenYes],
      both(
        implies(yes.is("Approved"), negate(thenNo.is("Denied"))),
        implies(no.is("Denied"), negate(thenYes.is("Approved"))),
      ),
    )
  })

  it.effect("takes no answer once it has run out", () => {
    const yes = instantiate(approve, "yes")

    return proved(
      [yes],
      implies(atLeast(yes.fact("now"), yes.fact("expiresAt")), negate(yes.is("Approved"))),
    )
  })

  it.effect("is asked to slow down for polling early, and by more each time", () =>
    proved(
      [first],
      implies(
        first.is("TooSoon"),
        both(
          negate(atLeast(first.fact("interval"), first.next("interval"))),
          negate(atLeast(first.fact("nextIfPolled"), first.next("nextPollAt"))),
        ),
      ),
    ),
  )

  it.effect("gives nothing away by polling that answering would not", () =>
    proved([first], same(first.next("approved"), first.fact("approved"))),
  )

  it.effect.each(
    Object.entries({ approve, deny, poll }).flatMap(([name, decision]) =>
      outcomesOf<string>(decision).map((outcome) => [name, outcome, decision] as const),
    ),
  )(
    "%s can reach %s, so no theorem is empty",
    Effect.fn(function* ([name, outcome, decision]) {
      const solver = yield* Solver
      const step = instantiate<string>(decision, name)

      assert.isTrue(yield* solver.satisfiable([step], step.is(outcome)))
    }),
  )

  it.effect("without its clause against reuse is refuted", () =>
    Effect.gen(function* () {
      const solver = yield* Solver
      const careless = {
        ...poll,
        clauses: poll.clauses.filter((clause) => clause.outcome !== "Used"),
      }
      const one = instantiate(careless, "one")
      const two = instantiate(careless, "two", after(one))

      assert.isFalse(
        yield* solver.proves([one, two], implies(one.is("Redeemed"), negate(two.is("Redeemed")))),
      )
    }),
  )
})
