import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Array, Console, Effect, FileSystem, Order, Schema, Stream } from "effect"
import { ChildProcess } from "effect/process"

class SubjectsFailed extends Schema.TaggedError<
  SubjectsFailed,
  { readonly brand: unique symbol }
>()("SubjectsFailed", { subjects: Schema.Array(Schema.String) }) {
  override get message() {
    return this.subjects.join(", ")
  }
}

const TEST = /^([a-z-]+)\/.*\.test\.ts$/

const subjectsIn = (files: ReadonlyArray<string>): ReadonlyArray<string> =>
  Array.sort(
    Array.dedupe(files.flatMap((file) => TEST.exec(file)?.slice(1, 2) ?? [])),
    Order.String,
  )

const run = Effect.fnUntraced(function* (subject: string) {
  const started = yield* ChildProcess.make("bun", ["run", "test:subject"], {
    env: { SUBJECT: subject },
    extendEnv: true,
  })
  const output = yield* Stream.mkString(Stream.decodeText(started.all))
  const code = yield* started.exitCode
  if (code !== 0) yield* Console.error(output)

  return { subject, isGood: code === 0 }
}, Effect.scoped)

const program = Effect.gen(function* () {
  const files = yield* FileSystem.FileSystem
  const found = yield* files.readDirectory("src", { recursive: true })
  const asked = yield* Effect.sync(() => Bun.argv.slice(2))
  const subjects = asked.length === 0 ? subjectsIn(found) : asked
  const results = yield* Effect.forEach(subjects, run, { concurrency: 4 })
  const failed = results.filter(({ isGood }) => !isGood).map(({ subject }) => subject)
  if (failed.length > 0) return yield* new SubjectsFailed({ subjects: failed })

  yield* Console.log(`${results.length} subjects pass, each covered by its own tests`)
})

BunRuntime.runMain(program.pipe(Effect.provide(BunServices.layer)))
