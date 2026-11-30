import { Context, Effect, Layer, Schema } from "effect"
import { init } from "z3-solver"
import type { Instance } from "./Smt.ts"

export class SolverError extends Schema.TaggedError<
  SolverError,
  { readonly brand: unique symbol }
>()("SolverError", { cause: Schema.Defect() }) {}

const failed = (cause: unknown) => new SolverError({ cause })

const prelude = "(declare-sort Text 0)"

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
      const { Z3 } = yield* Effect.tryPromise({
        try: () => init(),
        catch: failed,
      })

      const run = Effect.fn("Solver.run")(function* (script: string) {
        const answer = yield* Effect.tryPromise({
          try: () => Z3.eval_smtlib2_string(Z3.mk_context(Z3.mk_config()), script),
          catch: failed,
        })

        return answer.trim()
      })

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

        return yield* failed(answer)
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
