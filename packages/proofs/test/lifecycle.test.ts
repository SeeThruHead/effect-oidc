import {
  redeem,
  revoke,
  rotate,
  stand,
  use,
  useRefresh,
} from "@effect-oidc/provider/grant/Lifecycle"
import { take } from "@effect-oidc/provider/held-sign-in/HeldPolicy"
import { all, any, decide, not, on, type Decision } from "@effect-oidc/provider/rule/Rule"
import { assert, describe, layer } from "@effect/vitest"
import { Effect } from "effect"
import { atLeast, both, implies, instantiate, negate, same, type Instance } from "../src/Smt.ts"
import { Solver } from "../src/Solver.ts"

const grantFacts = ["active", "redeemed", "generation", "grantClient", "grantRedirectUri"] as const

const after = (instance: Instance<never>) =>
  Object.fromEntries(
    [...grantFacts, "challenged", "challenge", "expiresAt"].map((name) => [
      name,
      instance.next(name),
    ]),
  )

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

layer(Solver.layer)("grant lifecycle, for every state and input", (it) => {
  describe("authorization codes", () => {
    const first = instantiate(redeem, "first")
    const second = instantiate(redeem, "second", after(first))

    it.effect("a code is redeemed at most once", () =>
      proved([first, second], implies(first.is("Redeemed"), negate(second.is("Redeemed")))),
    )

    it.effect("a redemption is remembered by every later step", () =>
      proved([first], implies(first.fact("redeemed"), first.next("redeemed"))),
    )

    it.effect("a code works only for its own client, redirect URI and verifier", () =>
      proved(
        [first],
        implies(
          first.is("Redeemed"),
          both(
            same(first.fact("grantClient"), first.fact("client")),
            same(first.fact("grantRedirectUri"), first.fact("redirectUri")),
            same(first.fact("challenged"), first.fact("verified")),
            implies(
              first.fact("challenged"),
              same(first.fact("challenge"), first.fact("verifierDigest")),
            ),
          ),
        ),
      ),
    )

    it.effect("replaying a redeemed code revokes the grant", () =>
      proved([first], implies(first.is("Replayed"), negate(first.next("active")))),
    )

    it.effect("a replay by the holder of the code is always caught", () =>
      proved(
        [first, second],
        implies(
          both(
            first.is("Redeemed"),
            ...["client", "redirectUri", "verified", "verifierDigest"].map((name) =>
              same(first.fact(name), second.fact(name)),
            ),
          ),
          second.is("Replayed"),
        ),
      ),
    )

    it.effect("an expired code is never redeemed", () =>
      proved(
        [first],
        implies(atLeast(first.fact("now"), first.fact("expiresAt")), negate(first.is("Redeemed"))),
      ),
    )

    it.effect("someone without the code's binding cannot change the grant", () =>
      proved(
        [first],
        implies(
          negate(same(first.fact("grantClient"), first.fact("client"))),
          same(first.next("active"), first.fact("active")),
        ),
      ),
    )
  })

  describe("a sign-in that has ended", () => {
    const now = instantiate(stand, "now")
    const later = instantiate(stand, "later", { asOf: now.fact("asOf") })

    it.effect("never stands without its account, whatever else is so", () =>
      proved([now], implies(negate(now.fact("hasAccount")), now.is("AccountGone"))),
    )

    it.effect("never stands when everything ended after it began", () =>
      proved(
        [now],
        implies(negate(atLeast(now.fact("asOf"), now.fact("ended"))), negate(now.is("Stands"))),
      ),
    )

    it.effect("does not stand again, however often everything ends after", () =>
      proved(
        [now, later],
        implies(
          both(
            negate(atLeast(now.fact("asOf"), now.fact("ended"))),
            atLeast(later.fact("ended"), now.fact("ended")),
          ),
          negate(later.is("Stands")),
        ),
      ),
    )

    it.effect("does not stand in a session that was ended, unless it works offline", () =>
      proved(
        [now],
        implies(
          both(now.fact("sessionEnded"), negate(now.fact("keepsWorking"))),
          negate(now.is("Stands")),
        ),
      ),
    )

    it.effect("never stands after the session it came from, where that binds it", () =>
      proved([now], implies(atLeast(now.fact("now"), now.fact("until")), negate(now.is("Stands")))),
    )

    it.effect("stands otherwise", () =>
      proved(
        [now],
        implies(
          both(
            now.fact("hasAccount"),
            atLeast(now.fact("asOf"), now.fact("ended")),
            negate(now.fact("sessionEnded")),
            negate(atLeast(now.fact("now"), now.fact("until"))),
          ),
          now.is("Stands"),
        ),
      ),
    )
  })

  describe("a sign-in held for the app's next request", () => {
    const first = instantiate(take, "first")
    const second = instantiate(take, "second", { taken: first.next("taken") })

    it.effect("is taken at most once", () =>
      proved([first, second], implies(first.is("Taken"), negate(second.is("Taken")))),
    )

    it.effect("is not taken once it was superseded", () =>
      proved([first, second], implies(first.is("Superseded"), negate(second.is("Taken")))),
    )

    it.effect("answers nothing that may not ask", () =>
      proved([first], implies(first.fact("promptNone"), negate(first.is("Taken")))),
    )

    it.effect("answers nothing after its time", () =>
      proved(
        [first],
        implies(atLeast(first.fact("now"), first.fact("expiresAt")), negate(first.is("Taken"))),
      ),
    )

    it.effect("answers a request for a new sign-in only when that is its own", () =>
      proved(
        [first],
        implies(
          both(first.fact("promptLogin"), negate(first.fact("isItsOwn"))),
          negate(first.is("Taken")),
        ),
      ),
    )

    it.effect("is not taken after an ending, nor by a request about someone else", () =>
      proved(
        [first],
        both(
          implies(first.fact("ended"), negate(first.is("Taken"))),
          implies(first.fact("dropped"), negate(first.is("Taken"))),
          implies(first.fact("otherHint"), negate(first.is("Taken"))),
        ),
      ),
    )

    it.effect("while it waits, nothing is answered silently for another account", () =>
      proved(
        [first],
        implies(
          both(
            first.fact("promptNone"),
            first.fact("signedIn"),
            first.fact("otherAccount"),
            negate(first.is("Gone")),
          ),
          first.is("Contested"),
        ),
      ),
    )

    it.effect("never takes the place of another account's", () =>
      proved(
        [first],
        implies(
          both(first.fact("signedIn"), first.fact("otherAccount")),
          negate(first.is("Taken")),
        ),
      ),
    )
  })

  describe("refresh tokens", () => {
    const first = instantiate(rotate, "first")
    const second = instantiate(rotate, "second", {
      ...after(first),
      expiresAt: "|second.expiresAt|",
      presented: first.fact("presented"),
    })

    it.effect("a rotated refresh token is never rotated again", () =>
      proved(
        [first],
        implies(
          first.is("Rotated"),
          negate(same(first.next("generation"), first.fact("presented"))),
        ),
      ),
    )

    it.effect("presenting a rotated token again revokes the grant", () => {
      const reuse = instantiate(rotate, "reuse", {
        active: first.next("active"),
        generation: first.next("generation"),
        grantClient: first.next("grantClient"),
        presented: first.fact("presented"),
        client: first.fact("client"),
      })

      return proved(
        [first, reuse],
        implies(first.is("Rotated"), both(reuse.is("Reused"), negate(reuse.next("active")))),
      )
    })

    it.effect("a generation never goes back", () =>
      proved([first], atLeast(first.next("generation"), first.fact("generation"))),
    )

    it.effect("an expired refresh token is never rotated", () =>
      proved(
        [first],
        implies(atLeast(first.fact("now"), first.fact("expiresAt")), negate(first.is("Rotated"))),
      ),
    )

    it.effect("a refresh token reads as usable only while it could be rotated", () => {
      const reading = instantiate(useRefresh, "first")

      return proved(
        [first],
        same(
          both(reading.is("Usable"), same(first.fact("grantClient"), first.fact("client"))),
          first.is("Rotated"),
        ),
      )
    })

    it.effect("a refresh token works only for its own client", () =>
      proved(
        [first],
        implies(first.is("Rotated"), same(first.fact("grantClient"), first.fact("client"))),
      ),
    )

    it("chains the second request onto the state the first one left", () => {
      assert.notInclude(second.declarations.join(), "second.generation")
    })
  })

  describe("revocation", () => {
    const decisions = { redeem, rotate, revoke, use, useRefresh }

    it.effect.each(Object.entries(decisions))(
      "%s never brings a revoked grant back",
      ([name, decision]) => {
        const step = instantiate<string>(decision, name)

        return proved([step], implies(negate(step.fact("active")), negate(step.next("active"))))
      },
    )

    it.effect("a revoked grant issues nothing and lets nothing be used", () => {
      const code = instantiate(redeem, "code")
      const refresh = instantiate(rotate, "refresh")
      const access = instantiate(use, "access")

      return proved(
        [code, refresh, access],
        both(
          implies(negate(code.fact("active")), negate(code.is("Redeemed"))),
          implies(negate(refresh.fact("active")), negate(refresh.is("Rotated"))),
          implies(negate(access.fact("active")), negate(access.is("Usable"))),
        ),
      )
    })

    it.effect("its own client can always revoke a grant, and no other client can", () => {
      const step = instantiate(revoke, "step")

      return proved(
        [step],
        same(
          same(step.fact("grantClient"), step.fact("client")),
          both(step.is("Revoked"), negate(step.next("active"))),
        ),
      )
    })

    it.effect("an expired access token is never usable", () => {
      const step = instantiate(use, "step")

      return proved(
        [step],
        implies(atLeast(step.fact("now"), step.fact("expiresAt")), negate(step.is("Usable"))),
      )
    })
  })

  describe("the proofs themselves", () => {
    it.effect.each(
      Object.entries({ redeem, rotate, revoke, use, useRefresh }).flatMap(([name, decision]) =>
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

    it.effect("a rule without its replay clause is refuted", () =>
      Effect.gen(function* () {
        const solver = yield* Solver
        const careless = {
          ...redeem,
          clauses: redeem.clauses.filter((clause) => clause.outcome !== "Replayed"),
        }
        const first = instantiate(careless, "first")
        const second = instantiate(careless, "second", after(first))

        assert.isFalse(
          yield* solver.proves(
            [first, second],
            implies(first.is("Redeemed"), negate(second.is("Redeemed"))),
          ),
        )
      }),
    )

    it.effect("the solver and the interpreter agree on every form of condition", () =>
      Effect.gen(function* () {
        const solver = yield* Solver
        const facts = { yes: true, one: 1, two: 2, here: "a", there: "b" }
        const given = on<typeof facts>()
        const conditions = [
          given.flag("yes"),
          not(given.flag("yes")),
          all(given.flag("yes"), given.less("one", "two")),
          all(),
          any(given.equal("one", "two"), given.same("here", "there")),
          any(),
          given.less("two", "one"),
        ]
        const bindings = [
          "|case.yes|",
          same("|case.one|", "1"),
          same("|case.two|", "2"),
          negate(same("|case.here|", "|case.there|")),
        ]

        yield* Effect.forEach(
          conditions,
          Effect.fn(function* (when) {
            const decision = {
              clauses: [{ when, outcome: "held" as const, set: { one: given.plus("two", 3) } }],
              otherwise: "not" as const,
              set: {},
            }
            const step = instantiate(decision, "case", {})
            const everything = {
              declarations: [
                "(declare-const |case.yes| Bool)",
                "(declare-const |case.one| Int)",
                "(declare-const |case.two| Int)",
                "(declare-const |case.here| Text)",
                "(declare-const |case.there| Text)",
              ],
            }
            const verdict = decide(decision, facts)

            assert.isTrue(
              yield* solver.proves(
                [everything],
                implies(
                  both(...bindings),
                  both(step.is(verdict.outcome), same(step.next("one"), String(verdict.facts.one))),
                ),
              ),
            )
          }),
        )
      }),
    )

    it.effect("an answer that is neither sat nor unsat is an error", () =>
      Effect.gen(function* () {
        const solver = yield* Solver
        const undecided = { declarations: ["(declare-fun f (Int) Int)"] }
        const unknown = yield* Effect.flip(
          solver.satisfiable(
            [undecided],
            "(forall ((x Int)) (and (> (f (+ x 1)) (f x)) (= (f (f x)) (+ (f x) (* x x)))))",
          ),
        )
        const error = yield* Effect.flip(solver.satisfiable([], "nonsense"))

        assert.strictEqual(unknown.cause, "unknown")

        assert.strictEqual(error._tag, "SolverError")
      }),
    )
  })
})
