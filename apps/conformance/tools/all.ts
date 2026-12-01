import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect, FileSystem, Schema } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { listed } from "./Listed.ts"
import { RESULTS } from "./Report.ts"

class PlansFailed extends Schema.TaggedError<PlansFailed, { readonly brand: unique symbol }>()(
  "PlansFailed",
  { plans: Schema.Array(Schema.String) },
) {
  override get message() {
    return this.plans.join(", ")
  }
}

const script = Effect.fnUntraced(function* (
  args: ReadonlyArray<string>,
  env: Readonly<Record<string, string>>,
) {
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner

  return yield* spawner.exitCode(
    ChildProcess.make("bun", ["run", ...args], {
      env,
      extendEnv: true,
      stdout: "inherit",
      stderr: "inherit",
    }),
  )
})

const isPassed = Effect.fnUntraced(function* (name: string, features: string) {
  const files = yield* FileSystem.FileSystem
  yield* files.remove(`${RESULTS}/${name}.json`, { force: true })
  const started = yield* script(["suite:up"], { FEATURES: features })
  if (started !== 0) return false

  const code = yield* script(["suite", name], {})

  return code === 0
})

const program = Effect.gen(function* () {
  const asked = yield* Effect.sync(() => Bun.argv.slice(2))
  const plans = yield* listed
  const known = plans.map(({ name }) => name)
  const unknown = asked.filter((name) => !known.includes(name))
  if (unknown.length > 0) return yield* new PlansFailed({ plans: unknown })

  const wanted = plans.filter(({ name }) => asked.length === 0 || asked.includes(name))
  const results = yield* Effect.forEach(wanted, ({ features, name }) =>
    Effect.map(isPassed(name, features), (passed) => ({ name, passed })),
  )
  const failed = results.filter(({ passed }) => !passed).map(({ name }) => name)
  if (failed.length > 0) return yield* new PlansFailed({ plans: failed })
})

BunRuntime.runMain(program.pipe(Effect.provide(BunServices.layer)))
