import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Array, Config, Effect, FileSystem, Option, Schedule, Schema } from "effect"
import { configuration, plans } from "./plans.ts"
import { SuiteApi, type Image, type Module } from "./SuiteApi.ts"
import { Visitor, type Seen } from "./Visitor.ts"

const RESULTS = "../../conformance-results"

class NotDone extends Schema.TaggedError<NotDone, { readonly brand: unique symbol }>()("NotDone", {
  module: Schema.String,
}) {}

const decodeReport = Schema.decodeEffect(
  Schema.fromJsonString(
    Schema.Struct({
      plan: Schema.String,
      modules: Schema.Array(Schema.Struct({ module: Schema.String, result: Schema.String })),
    }),
  ),
)

const { browser: _browser, override: _override, ...manual } = configuration

const severalVariants = new Set(["implicit", "hybrid"])

const fileFor = (name: string, { testModule, variant }: Module): string => {
  if (!severalVariants.has(name)) return testModule

  return `${testModule}-${(variant?.["response_type"] ?? "").replaceAll(" ", "+")}`
}

const onlyShowsSignIn = (module: string): boolean => module.startsWith("oidcc-registration-")

const program = Effect.gen(function* () {
  const name = yield* Config.String("NAME")
  const files = yield* FileSystem.FileSystem
  const suite = yield* SuiteApi
  const directory = `${RESULTS}/review/${name}`
  const text = yield* files.readFileString(`${RESULTS}/${name}.json`)
  const { modules, plan } = yield* decodeReport(text)
  const wanted = modules.filter(({ result }) => result === "REVIEW").map(({ module }) => module)

  yield* files.makeDirectory(directory, { recursive: true })
  yield* suite.ready
  const created = yield* suite.createPlan(plan, plans[plan] ?? {}, manual)

  const waitingFor = Effect.fnUntraced(function* (id: string) {
    const images = yield* suite.images(id)

    return Array.findFirst(images, ({ img, upload }) => upload !== undefined && img === undefined)
  })

  const keep = Effect.fnUntraced(function* (
    file: string,
    id: string,
    { msg, upload = "" }: Image,
    seen: Seen,
  ) {
    yield* suite.upload(id, upload, seen.png)
    yield* files.writeFile(`${directory}/${file}.png`, Buffer.from(seen.png, "base64"))
    yield* files.writeFileString(`${directory}/${file}.txt`, `${msg ?? ""}\n`)
  })

  const step = Effect.fnUntraced(function* (module: Module, id: string) {
    const visitor = yield* Visitor
    const { status } = yield* suite.info(id)
    if (status === "FINISHED" || status === "INTERRUPTED") return status

    const [url] = yield* suite.urlsToVisit(id)
    if (url === undefined) return yield* new NotDone({ module: module.testModule })

    const waiting = yield* waitingFor(id)
    const seen = yield* visitor.visit(url, onlyShowsSignIn(module.testModule))
    yield* suite.markVisited(id, url)
    yield* Effect.transposeOption(
      Option.map(Option.all([waiting, seen]), ([image, page]) =>
        keep(fileFor(name, module), id, image, page),
      ),
    )

    return yield* new NotDone({ module: module.testModule })
  })

  const review = Effect.fnUntraced(function* (module: Module) {
    const id = yield* suite.start(created.id, module)
    yield* step(module, id).pipe(
      Effect.retry({
        while: (error) => error._tag === "NotDone",
        schedule: Schedule.spaced("1 second"),
        times: 40,
      }),
    )
    const result = yield* suite.settled(id)
    const images = yield* suite.images(id)
    const uploaded = images.filter((image) => image.img !== undefined).length
    yield* Effect.logInfo(`${result} ${module.testModule}, ${uploaded} uploaded (log ${id})`)
  }, Effect.provide(Visitor.layer))

  yield* Effect.forEach(
    created.modules.filter(({ testModule }) => wanted.includes(testModule)),
    (module) => Effect.catch(review(module), (error) => Effect.logError(module.testModule, error)),
  )
})

BunRuntime.runMain(program.pipe(Effect.provide([SuiteApi.layer, BunServices.layer])))
