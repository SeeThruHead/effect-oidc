import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Config, Effect, FileSystem, Schema } from "effect"
import { configurationFor, variantFor } from "./plans.ts"
import { SuiteApi, type Module } from "./SuiteApi.ts"

class SuiteFailed extends Schema.TaggedError<SuiteFailed, { readonly brand: unique symbol }>()(
  "SuiteFailed",
  { plan: Schema.String, modules: Schema.Array(Schema.String) },
) {}

const ACCEPTED = new Set(["PASSED", "WARNING", "REVIEW", "SKIPPED"])

const ModuleResult = Schema.Struct({
  module: Schema.String,
  result: Schema.String,
  findings: Schema.Array(Schema.Struct({ condition: Schema.String, message: Schema.String })),
})
type ModuleResult = typeof ModuleResult.Type

const Report = Schema.Struct({
  plan: Schema.String,
  suite: Schema.String,
  modules: Schema.Array(ModuleResult),
})

const encodeReport = Schema.encodeEffect(Schema.fromJsonString(Report, { space: 2 }))

const program = Effect.gen(function* () {
  const plan = yield* Config.String("PLAN")
  const version = yield* Config.String("SUITE_VERSION")
  const only = yield* Config.String("ONLY").pipe(Config.withDefault(""))
  const output = yield* Config.String("OUTPUT")
  const files = yield* FileSystem.FileSystem
  const suite = yield* SuiteApi

  yield* suite.ready
  const configuration = yield* configurationFor(plan)
  const variant = yield* variantFor(plan)
  const created = yield* suite.createPlan(plan, variant, configuration)
  yield* Effect.logInfo(`plan ${created.id}, ${created.modules.length} modules`)

  const run = Effect.fnUntraced(function* (module: Module) {
    const id = yield* suite.start(created.id, module)
    if (module.testModule === "oidcc-server-rotate-keys") yield* suite.rotateThenContinue(id)

    const result = yield* suite.settled(id)
    const findings = result === "PASSED" ? [] : yield* suite.findings(id)
    yield* Effect.logInfo(`${result} ${module.testModule}`, ...findings)

    const done: ModuleResult = { module: module.testModule, result, findings }

    return done
  })

  const wanted = created.modules.filter(({ testModule }) => testModule.includes(only))
  const modules = yield* Effect.forEach(wanted, run)
  const report = yield* encodeReport({ plan, suite: version, modules })
  yield* files.writeFileString(output, `${report}\n`)

  const failed = modules.filter(({ result }) => !ACCEPTED.has(result))
  if (failed.length > 0)
    return yield* new SuiteFailed({ plan, modules: failed.map(({ module }) => module) })
})

BunRuntime.runMain(program.pipe(Effect.provide([SuiteApi.layer, BunServices.layer])))
