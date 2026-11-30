import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Config, Duration, Effect, FileSystem, Layer, Schedule, Schema } from "effect"
import { FetchHttpClient, HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http"
import { configuration, plans } from "./plans.ts"

class SuiteFailed extends Schema.TaggedError<SuiteFailed, { readonly brand: unique symbol }>()(
  "SuiteFailed",
  { plan: Schema.String, modules: Schema.Array(Schema.String) },
) {}

class StillRunning extends Schema.TaggedError<StillRunning, { readonly brand: unique symbol }>()(
  "StillRunning",
  { test: Schema.String },
) {}

const Variant = Schema.Record(Schema.String, Schema.String)

const Plan = Schema.Struct({
  id: Schema.String,
  modules: Schema.Array(
    Schema.Struct({ testModule: Schema.String, variant: Schema.optionalKey(Variant) }),
  ),
})

const Started = Schema.Struct({ id: Schema.String })

const Info = Schema.Struct({
  status: Schema.String,
  result: Schema.optionalKey(Schema.NullOr(Schema.String)),
})

const LogEntry = Schema.Struct({
  src: Schema.optionalKey(Schema.String),
  msg: Schema.optionalKey(Schema.NullOr(Schema.String)),
  result: Schema.optionalKey(Schema.NullOr(Schema.String)),
})

const ACCEPTED = new Set(["PASSED", "WARNING", "REVIEW", "SKIPPED"])

const Finding = Schema.Struct({ condition: Schema.String, message: Schema.String })

const ModuleResult = Schema.Struct({
  module: Schema.String,
  result: Schema.String,
  findings: Schema.Array(Finding),
})
type ModuleResult = typeof ModuleResult.Type

const Report = Schema.Struct({
  plan: Schema.String,
  suite: Schema.String,
  modules: Schema.Array(ModuleResult),
})

const encodeVariant = Schema.encodeEffect(Schema.fromJsonString(Variant))

const encodeReport = Schema.encodeEffect(Schema.fromJsonString(Report, { space: 2 }))

const selected = (modules: ReadonlyArray<(typeof Plan.Type)["modules"][number]>, only: string) =>
  modules.filter(({ testModule }) => testModule.includes(only))

const program = Effect.gen(function* () {
  const plan = yield* Config.String("PLAN")
  const base = yield* Config.String("SUITE_API")
  const version = yield* Config.String("SUITE_VERSION")
  const only = yield* Config.String("ONLY").pipe(Config.withDefault(""))
  const op = yield* Config.String("OP_URL")
  const output = yield* Config.String("OUTPUT")
  const files = yield* FileSystem.FileSystem
  const http = yield* HttpClient.HttpClient
  const plain = HttpClient.filterStatusOk(http)
  const client = plain.pipe(HttpClient.mapRequest(HttpClientRequest.prependUrl(base)))

  const get = <A>(path: string, schema: Schema.ConstraintCodec<A, unknown>) =>
    client.get(path).pipe(Effect.flatMap(HttpClientResponse.schemaBodyJson(schema)))

  yield* client
    .get("/api/runner/available")
    .pipe(Effect.retry(Schedule.spaced("2 seconds")), Effect.timeout("3 minutes"))

  const variant = yield* encodeVariant(plans[plan] ?? {})
  const created = yield* HttpClientRequest.post("/api/plan").pipe(
    HttpClientRequest.setUrlParams({ planName: plan, variant }),
    HttpClientRequest.bodyJson(configuration),
    Effect.flatMap(client.execute),
    Effect.flatMap(HttpClientResponse.schemaBodyJson(Plan)),
  )
  yield* Effect.logInfo(`plan ${created.id}, ${created.modules.length} modules`)

  const settled = Effect.fnUntraced(function* (id: string) {
    const info = yield* get(`/api/info/${id}`, Info)
    if (info.status !== "FINISHED" && info.status !== "INTERRUPTED")
      return yield* new StillRunning({ test: id })

    return info.status === "INTERRUPTED" ? "INTERRUPTED" : (info.result ?? "UNKNOWN")
  })

  const findingsOf = Effect.fnUntraced(function* (id: string) {
    const entries = yield* get(`/api/log/${id}`, Schema.Array(LogEntry))

    return entries
      .filter(({ result }) => result === "FAILURE" || result === "WARNING")
      .map(({ msg, src }) => ({ condition: src ?? "", message: msg ?? "" }))
  })

  const waitForConfigured = Effect.fnUntraced(function* (id: string) {
    const info = yield* get(`/api/info/${id}`, Info)
    if (info.status !== "CONFIGURED") return yield* new StillRunning({ test: id })
  })

  const rotateThenStart = Effect.fnUntraced(function* (id: string) {
    yield* waitForConfigured(id).pipe(
      Effect.retry({ schedule: Schedule.spaced("1 second"), times: 30 }),
    )
    yield* plain.execute(HttpClientRequest.post(`${op}/conformance/rotate-keys`))
    yield* Effect.sleep("6 seconds")
    yield* client.execute(HttpClientRequest.post(`/api/runner/${id}`))
  })

  const run = Effect.fnUntraced(function* (module: (typeof Plan.Type)["modules"][number]) {
    const chosen = yield* encodeVariant(module.variant ?? {})
    const started = yield* HttpClientRequest.post("/api/runner").pipe(
      HttpClientRequest.setUrlParams({
        test: module.testModule,
        plan: created.id,
        variant: chosen,
      }),
      client.execute,
      Effect.flatMap(HttpClientResponse.schemaBodyJson(Started)),
    )
    if (module.testModule === "oidcc-server-rotate-keys") yield* rotateThenStart(started.id)

    const result = yield* settled(started.id).pipe(
      Effect.retry({
        while: (error) => error._tag === "StillRunning",
        schedule: Schedule.spaced("1 second"),
      }),
      Effect.timeoutOrElse({
        duration: Duration.minutes(3),
        orElse: () => Effect.succeed("TIMEOUT"),
      }),
    )
    const findings = result === "PASSED" ? [] : yield* findingsOf(started.id)
    yield* Effect.logInfo(`${result} ${module.testModule}`, ...findings)

    const done: ModuleResult = { module: module.testModule, result, findings }

    return done
  })

  const modules = yield* Effect.forEach(selected(created.modules, only), run)
  const report = yield* encodeReport({ plan, suite: version, modules })
  yield* files.writeFileString(output, `${report}\n`)

  const failed = modules.filter(({ result }) => !ACCEPTED.has(result))
  if (failed.length > 0)
    return yield* new SuiteFailed({ plan, modules: failed.map(({ module }) => module) })
})

const selfSigned: BunFetchRequestInit = { tls: { rejectUnauthorized: false } }

const Insecure = Layer.succeed(FetchHttpClient.RequestInit, selfSigned)

BunRuntime.runMain(
  program.pipe(
    Effect.provide([FetchHttpClient.layer.pipe(Layer.provide(Insecure)), BunServices.layer]),
  ),
)
