import { Effect, Schedule, Schema, Stream } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { act, origin } from "./Running.ts"

const PORT = 18_099

const IMAGE = "effect-oidc-e2e-app"

const NAME = "effect-oidc-e2e-app"

export const address = `http://localhost:${PORT}`

export class RealAppFailed extends Schema.TaggedError<
  RealAppFailed,
  { readonly brand: unique symbol }
>()("RealAppFailed", { command: Schema.String, output: Schema.String }) {}

const docker = Effect.fnUntraced(function* (
  args: ReadonlyArray<string>,
  env: Readonly<Record<string, string>> = {},
) {
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
  const running = yield* spawner.spawn(ChildProcess.make("docker", args, { env, extendEnv: true }))
  const output = yield* Stream.mkString(Stream.decodeText(running.all))
  const code = yield* running.exitCode
  if (code !== 0) return yield* new RealAppFailed({ command: args[0] ?? "", output })
}, Effect.scoped)

const isUp = act(() => Bun.fetch(`${address}/`, { redirect: "manual" })).pipe(
  Effect.retry({ times: 50, schedule: Schedule.spaced("200 millis") }),
)

export const start = Effect.fnUntraced(function* (client: {
  readonly id: string
  readonly secret: string
}) {
  const variables = ["APP_PORT", "ISSUER", "CLIENT_ID", "CLIENT_SECRET"]
  yield* docker(["build", "-q", "-t", IMAGE, `${import.meta.dirname}/apache`])
  yield* Effect.acquireRelease(
    docker(
      [
        "run",
        "-d",
        "--rm",
        "--name",
        NAME,
        "--network",
        "host",
        ...variables.flatMap((name) => ["-e", name]),
        IMAGE,
      ],
      {
        APP_PORT: String(PORT),
        ISSUER: origin,
        CLIENT_ID: client.id,
        CLIENT_SECRET: client.secret,
      },
    ),
    () => Effect.ignore(docker(["rm", "-f", NAME])),
  )
  yield* isUp
})
