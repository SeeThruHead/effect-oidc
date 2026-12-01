import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Config, DateTime, Effect, FileSystem, Option, Schema } from "effect"
import { configurationFor, variantFor } from "./plans.ts"
import { encode, type ModuleResult } from "./Report.ts"
import { SuiteApi, type Module } from "./SuiteApi.ts"

class SuiteFailed extends Schema.TaggedError<SuiteFailed, { readonly brand: unique symbol }>()(
  "SuiteFailed",
  { plan: Schema.String, modules: Schema.Array(Schema.String) },
) {}

const ACCEPTED = new Set(["PASSED", "WARNING", "REVIEW", "SKIPPED"])

const program = Effect.gen(function* () {
  const plan = yield* Config.String("PLAN")
  const version = yield* Config.String("SUITE_VERSION")
  const only = yield* Config.String("ONLY").pipe(Config.withDefault(""))
  const output = yield* Config.String("OUTPUT")
  const commit = yield* Config.String("COMMIT")
  const run = yield* Config.option(Config.String("RUN"))
  const date = yield* DateTime.now
  const files = yield* FileSystem.FileSystem
  const suite = yield* SuiteApi

  yield* suite.ready
  const configuration = yield* configurationFor(plan)
  const variant = yield* variantFor(plan)
  const created = yield* suite.createPlan(plan, variant, configuration)
  yield* Effect.logInfo(`plan ${created.id}, ${created.modules.length} modules`)

  const tried = Effect.fnUntraced(function* (module: Module) {
    const id = yield* suite.start(created.id, module)
    if (module.testModule === "oidcc-server-rotate-keys") yield* suite.rotateThenContinue(id)

    const result = yield* suite.settled(id)
    const findings = result === "PASSED" ? [] : yield* suite.findings(id)
    yield* Effect.logInfo(`${result} ${module.testModule}`, ...findings)

    const done: ModuleResult = { module: module.testModule, result, findings }

    return done
  })

  const wanted = created.modules.filter(({ testModule }) => testModule.includes(only))
  const modules = yield* Effect.forEach(wanted, tried)
  const report = yield* encode({
    plan,
    suite: version,
    commit,
    date,
    ...(Option.isSome(run) ? { run: run.value } : {}),
    modules,
  })
  yield* files.writeFileString(output, `${report}\n`)

  const failed = modules.filter(({ result }) => !ACCEPTED.has(result))
  if (failed.length > 0)
    return yield* new SuiteFailed({ plan, modules: failed.map(({ module }) => module) })
})

BunRuntime.runMain(program.pipe(Effect.provide([SuiteApi.layer, BunServices.layer])))
