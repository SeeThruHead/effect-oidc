import { Context, Effect, Layer, Schema } from "effect"
import { init } from "z3-solver"
import type { Instance } from "./Smt.ts"

export class SolverError extends Schema.TaggedError<
  SolverError,
  { readonly brand: unique symbol }
>()("SolverError", { cause: Schema.Defect() }) {}

const MOST_WORK = 200_000

const prelude = `(set-option :rlimit ${MOST_WORK})\n(declare-sort Text 0)`

const decodeAnswer = Schema.decodeUnknownEffect(Schema.String)

export class Solver extends Context.Service<
  Solver,
  {
    readonly satisfiable: (
      instances: ReadonlyArray<Pick<Instance<never>, "declarations">>,
      claim: string,
    ) => Effect.Effect<boolean, SolverError>
    readonly proves: (
      instances: ReadonlyArray<Pick<Instance<never>, "declarations">>,
      claim: string,
    ) => Effect.Effect<boolean, SolverError>
  }
>()("effect-oidc/proofs/Solver") {
  static readonly layer = Layer.effect(
    Solver,
    Effect.gen(function* () {
      const { Z3, em } = yield* Effect.tryPromise({
        try: () => init(),
        catch: (cause) => new SolverError({ cause }),
      })

      const openContext = Effect.acquireRelease(
        Effect.sync(() => Z3.mk_context(Z3.mk_config())),
        (context) => Effect.sync(() => Z3.del_context(context)),
      )

      const run = Effect.fn("Solver.run")(
        function* (script: string) {
          const context = yield* openContext
          const answer = yield* decodeAnswer(
            em.ccall("Z3_eval_smtlib2_string", "string", ["number", "string"], [context, script]),
          )

          return answer.trim()
        },
        Effect.scoped,
        Effect.mapError((cause) => new SolverError({ cause })),
      )

      const satisfiable = Effect.fn("Solver.satisfiable")(function* (
        instances: ReadonlyArray<Pick<Instance<never>, "declarations">>,
        claim: string,
      ) {
        const answer = yield* run(
          [
            prelude,
            ...instances.flatMap((each) => each.declarations),
            `(assert ${claim})`,
            "(check-sat)",
          ].join("\n"),
        )
        if (answer === "sat") return true
        if (answer === "unsat") return false

        return yield* new SolverError({ cause: answer })
      })

      const proves = Effect.fn("Solver.proves")(function* (
        instances: ReadonlyArray<Pick<Instance<never>, "declarations">>,
        claim: string,
      ) {
        return !(yield* satisfiable(instances, `(not ${claim})`))
      })

      return Solver.of({ satisfiable, proves })
    }),
  )
}
