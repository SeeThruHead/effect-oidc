import { Config, Context, Duration, Effect, Layer, Schedule, Schema } from "effect"
import {
  FetchHttpClient,
  HttpBody,
  HttpClient,
  HttpClientRequest,
  HttpClientResponse,
} from "effect/http"

export class StillRunning extends Schema.TaggedError<
  StillRunning,
  { readonly brand: unique symbol }
>()("StillRunning", { test: Schema.String }) {}

const Variant = Schema.Record(Schema.String, Schema.String)
export type Variant = typeof Variant.Type

const Module = Schema.Struct({
  testModule: Schema.String,
  variant: Schema.optionalKey(Schema.NullOr(Variant)),
})
export type Module = typeof Module.Type

const Plan = Schema.Struct({ id: Schema.String, modules: Schema.Array(Module) })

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

const Runner = Schema.Struct({
  browser: Schema.optionalKey(
    Schema.Struct({ urls: Schema.Array(Schema.String), visited: Schema.Array(Schema.String) }),
  ),
})

const Image = Schema.Struct({
  upload: Schema.optionalKey(Schema.String),
  msg: Schema.optionalKey(Schema.NullOr(Schema.String)),
  img: Schema.optionalKey(Schema.String),
})
export type Image = typeof Image.Type

const encodeVariant = Schema.encodeEffect(Schema.fromJsonString(Variant))

const selfSigned: BunFetchRequestInit = { tls: { rejectUnauthorized: false } }

const Insecure = Layer.succeed(FetchHttpClient.RequestInit, selfSigned)

const PATIENCE = Duration.minutes(3)

const make = Effect.gen(function* () {
  const base = yield* Config.String("SUITE_API")
  const op = yield* Config.String("OP_URL")
  const http = yield* HttpClient.HttpClient
  const plain = HttpClient.filterStatusOk(http)
  const client = plain.pipe(HttpClient.mapRequest(HttpClientRequest.prependUrl(base)))

  const get = <A>(path: string, schema: Schema.ConstraintCodec<A, unknown>) =>
    client.get(path).pipe(Effect.flatMap(HttpClientResponse.schemaBodyJson(schema)))

  const ready = client
    .get("/api/runner/available")
    .pipe(Effect.retry(Schedule.spaced("2 seconds")), Effect.timeout(PATIENCE))

  const createPlan = Effect.fn("SuiteApi.createPlan")(function* (
    planName: string,
    variant: Variant,
    configuration: unknown,
  ) {
    const chosen = yield* encodeVariant(variant)

    return yield* HttpClientRequest.post("/api/plan").pipe(
      HttpClientRequest.setUrlParams({ planName, variant: chosen }),
      HttpClientRequest.bodyJson(configuration),
      Effect.flatMap(client.execute),
      Effect.flatMap(HttpClientResponse.schemaBodyJson(Plan)),
    )
  })

  const start = Effect.fn("SuiteApi.start")(function* (plan: string, module: Module) {
    const variant = yield* encodeVariant(module.variant ?? {})
    const started = yield* HttpClientRequest.post("/api/runner").pipe(
      HttpClientRequest.setUrlParams({ test: module.testModule, plan, variant }),
      client.execute,
      Effect.flatMap(HttpClientResponse.schemaBodyJson(Started)),
    )

    return started.id
  })

  const info = (id: string) => get(`/api/info/${id}`, Info)

  const outcome = Effect.fnUntraced(function* (id: string) {
    const { result, status } = yield* info(id)
    if (status === "INTERRUPTED") return status
    if (status !== "FINISHED") return yield* new StillRunning({ test: id })

    return result ?? "UNKNOWN"
  })

  const settled = (id: string) =>
    outcome(id).pipe(
      Effect.retry({
        while: (error) => error._tag === "StillRunning",
        schedule: Schedule.spaced("1 second"),
      }),
      Effect.timeoutOrElse({ duration: PATIENCE, orElse: () => Effect.succeed("TIMEOUT") }),
    )

  const findings = Effect.fn("SuiteApi.findings")(function* (id: string) {
    const entries = yield* get(`/api/log/${id}`, Schema.Array(LogEntry))

    return entries
      .filter(({ result }) => result === "FAILURE" || result === "WARNING")
      .map(({ msg, src }) => ({ condition: src ?? "", message: msg ?? "" }))
  })

  const configured = Effect.fnUntraced(function* (id: string) {
    const { status } = yield* info(id)
    if (status !== "CONFIGURED") return yield* new StillRunning({ test: id })
  })

  const rotateThenContinue = Effect.fn("SuiteApi.rotateThenContinue")(function* (id: string) {
    yield* configured(id).pipe(Effect.retry({ schedule: Schedule.spaced("1 second"), times: 30 }))
    yield* plain.execute(HttpClientRequest.post(`${op}/conformance/rotate-keys`))
    yield* Effect.sleep("6 seconds")
    yield* client.execute(HttpClientRequest.post(`/api/runner/${id}`))
  })

  const urlsToVisit = Effect.fn("SuiteApi.urlsToVisit")(function* (id: string) {
    const { browser } = yield* get(`/api/runner/${id}`, Runner)

    return browser?.urls ?? []
  })

  const markVisited = (id: string, url: string) =>
    client.execute(
      HttpClientRequest.post(`/api/runner/browser/${id}/visit`).pipe(
        HttpClientRequest.setUrlParams({ url }),
      ),
    )

  const images = (id: string) => get(`/api/log/${id}/images`, Schema.Array(Image))

  const upload = (id: string, placeholder: string, png: string) =>
    client.execute(
      HttpClientRequest.post(`/api/log/${id}/images/${placeholder}`).pipe(
        HttpClientRequest.setBody(HttpBody.text(`data:image/png;base64,${png}`, "text/plain")),
      ),
    )

  return {
    ready,
    createPlan,
    start,
    info,
    settled,
    findings,
    rotateThenContinue,
    urlsToVisit,
    markVisited,
    images,
    upload,
  }
})

export class SuiteApi extends Context.Service<SuiteApi, Effect.Success<typeof make>>()(
  "@effect-oidc/conformance/SuiteApi",
) {
  static readonly layer = Layer.effect(SuiteApi, make).pipe(
    Layer.provide(FetchHttpClient.layer),
    Layer.provide(Insecure),
  )
}
