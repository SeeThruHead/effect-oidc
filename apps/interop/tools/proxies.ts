import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Config, Effect, FileSystem, Schedule, Schema } from "effect"
import { FetchHttpClient, HttpClient, HttpClientRequest } from "effect/http"

class ProxiesFailed extends Schema.TaggedError<ProxiesFailed, { readonly brand: unique symbol }>()(
  "ProxiesFailed",
  { failed: Schema.Array(Schema.String) },
) {}

const HEADER = "x-forwarded-tls-client-cert"

const port = (name: string, fallback: number) => Config.Int(name).pipe(Config.withDefault(fallback))

const settings = Config.all({
  caddyAny: port("CADDY_ANY", 18_543),
  caddyVerified: port("CADDY_VERIFIED", 18_544),
  direct: port("DIRECT", 18_743),
  traefikAny: port("TRAEFIK_ANY", 18_643),
  traefikVerified: port("TRAEFIK_VERIFIED", 18_644),
})

type Pair = { readonly cert: string; readonly key: string }

type Place = {
  readonly name: string
  readonly port: number
  readonly host: string
  readonly verifies: boolean
}

type Trial = {
  readonly says: string
  readonly certificate: Pair | undefined
  readonly forged: string | undefined
}

const Answer = Schema.fromJsonString(
  Schema.Struct({
    access_token: Schema.optionalKey(Schema.String),
    active: Schema.optionalKey(Schema.Boolean),
    cnf: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)),
  }),
)

const decodeAnswer = Schema.decodeUnknownEffect(Answer)

const program = Effect.gen(function* () {
  const files = yield* FileSystem.FileSystem
  const http = yield* HttpClient.HttpClient
  const ports = yield* settings
  const read = (name: string) => files.readFileString(`.data/${name}`)

  const pairOf = Effect.fnUntraced(function* (name: string) {
    const pair: Pair = { cert: yield* read(`${name}.crt`), key: yield* read(`${name}.key`) }

    return pair
  })

  const web = yield* read("web.crt")
  const worker = yield* pairOf("worker")
  const other = yield* pairOf("other")
  const impostor = yield* pairOf("impostor")
  const bare = worker.cert.replaceAll(/-----[A-Z ]+-----|\s/g, "")

  const places: ReadonlyArray<Place> = [
    { name: "Caddy", port: ports.caddyAny, host: "op.test", verifies: false },
    { name: "Caddy", port: ports.caddyVerified, host: "op.test", verifies: true },
    { name: "Traefik", port: ports.traefikAny, host: "op.test", verifies: false },
    { name: "Traefik", port: ports.traefikVerified, host: "verified.test", verifies: true },
  ]

  const ask = Effect.fnUntraced(function* (
    place: Place,
    path: string,
    form: Readonly<Record<string, string>>,
    { certificate, forged }: Pick<Trial, "certificate" | "forged">,
  ) {
    const init: BunFetchRequestInit = {
      keepalive: false,
      tls: { ca: web, serverName: place.host, ...certificate },
    }
    const request = HttpClientRequest.post(`https://127.0.0.1:${place.port}${path}`).pipe(
      HttpClientRequest.bodyUrlParams(form),
      HttpClientRequest.setHeader("host", place.host),
      (made) => (forged === undefined ? made : HttpClientRequest.setHeader(made, HEADER, forged)),
    )
    const response = yield* http
      .execute(request)
      .pipe(Effect.timeout("10 seconds"), Effect.provideService(FetchHttpClient.RequestInit, init))
    const text = yield* response.text

    return { status: response.status, text }
  })

  const asked = (place: Place, trial: Pick<Trial, "certificate" | "forged">) =>
    ask(place, "/token", { grant_type: "client_credentials", client_id: "worker" }, trial)

  const isKnown = Effect.fnUntraced(function* (place: Place) {
    const own = { certificate: worker, forged: undefined }
    const reply = yield* asked(place, own)
    const { access_token: token = "" } = yield* decodeAnswer(reply.text)
    const described = yield* ask(place, "/introspect", { client_id: "worker", token }, own)
    const { active, cnf = {} } = yield* decodeAnswer(described.text)

    return reply.status === 200 && active === true && cnf["x5t#S256"] !== undefined
  })

  const refusals: ReadonlyArray<Trial> = [
    { says: "no certificate", certificate: undefined, forged: undefined },
    { says: "another app's certificate", certificate: other, forged: undefined },
    { says: "the same name from another authority", certificate: impostor, forged: undefined },
    { says: "no certificate, and a forged header", certificate: undefined, forged: bare },
    {
      says: "no certificate, and a forged PEM header",
      certificate: undefined,
      forged: encodeURIComponent(worker.cert),
    },
    { says: "another app's certificate, and a forged header", certificate: other, forged: bare },
    { says: "another authority's, and a forged header", certificate: impostor, forged: bare },
    { says: "another app's, and forged beside it", certificate: other, forged: `${bare},${bare}` },
  ]

  const isRefused = (place: Place, trial: Trial) =>
    asked(place, trial).pipe(
      Effect.map(({ status }) => status === 401),
      Effect.catchTag("HttpClientError", () =>
        Effect.succeed(place.verifies && trial.certificate === impostor),
      ),
    )

  const check = Effect.fnUntraced(function* <E>(
    place: Place,
    says: string,
    run: Effect.Effect<boolean, E>,
  ) {
    const isGood = yield* Effect.catchCause(run, (cause) =>
      Effect.as(Effect.logError(cause), false),
    )
    const line = `${place.name}, ${place.verifies ? "verifying" : "passing on"}: ${says}`
    yield* Effect.logInfo(`${isGood ? "good" : "BAD "} ${line}`)

    return isGood ? [] : [line]
  })

  const ready = (place: Place) =>
    asked(place, { certificate: worker, forged: undefined }).pipe(
      Effect.flatMap(({ status }) =>
        status === 200 ? Effect.void : Effect.fail(`${place.name} answered ${status}`),
      ),
      Effect.retry({ times: 30, schedule: Schedule.spaced("1 second") }),
      Effect.ignore,
    )

  const through = Effect.fnUntraced(function* (place: Place) {
    yield* ready(place)
    const known = yield* check(place, "its own certificate is known", isKnown(place))
    const refused = yield* Effect.forEach(refusals, (trial) =>
      check(place, `refuses ${trial.says}`, isRefused(place, trial)),
    )

    return [...known, ...refused.flat()]
  })

  const behind = Effect.fnUntraced(function* (forged: string) {
    const request = HttpClientRequest.post(`http://127.0.0.1:${ports.direct}/token`).pipe(
      HttpClientRequest.bodyUrlParams({ grant_type: "client_credentials", client_id: "worker" }),
      HttpClientRequest.setHeader(HEADER, forged),
    )
    const { status } = yield* http.execute(request)

    return status === 200
  })

  const all = yield* Effect.forEach(places, through)
  const direct: Place = { name: "No proxy", port: ports.direct, host: "", verifies: false }
  const controls = yield* Effect.forEach([bare, encodeURIComponent(worker.cert)], (forged) =>
    check(direct, "a forged header would work", behind(forged)),
  )
  const failed = [...all, ...controls].flat()
  if (failed.length > 0) return yield* new ProxiesFailed({ failed })

  yield* Effect.logInfo("every case behaved")
})

BunRuntime.runMain(program.pipe(Effect.provide([BunServices.layer, FetchHttpClient.layer])))
