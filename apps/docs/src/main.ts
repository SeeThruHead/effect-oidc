import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Console, Effect } from "effect"
import { Argument, Command } from "effect/cli"
import { write } from "./Site.ts"

const root = new URL("../../..", import.meta.url).pathname.replace(/\/$/, "")

const program = Command.make(
  "docs",
  {
    directory: Argument.Directory("directory").pipe(
      Argument.withDescription("Where to write the site"),
      Argument.withDefault("dist"),
    ),
  },
  Effect.fn(function* ({ directory }) {
    const count = yield* write(root, directory)

    yield* Console.log(`${count} pages are in ${directory}`)
  }),
).pipe(Command.withDescription("Build the documentation site"), Command.run({ version: "0.0.0" }))

BunRuntime.runMain(program.pipe(Effect.provide(BunServices.layer)))
