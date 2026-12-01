import * as QuietTracer from "@effect-oidc/provider/http/QuietTracer"
import { BunCrypto, BunHttpServer, BunRuntime, BunServices } from "@effect/platform-bun"
import { Console, Effect, Layer, Option } from "effect"
import { Argument, Command } from "effect/cli"
import { SecureRandom } from "effect/crypto"
import { Base64Url } from "effect/encoding"
import { FetchHttpClient, HttpRouter } from "effect/http"
import { Otlp, OtlpSerialization } from "effect/observability"
import { backUp, restore } from "./app/Backup.ts"
import * as Database from "./app/Database.ts"
import * as Server from "./app/Server.ts"
import { Settings } from "./app/Settings.ts"
import { PocketIdDatabase } from "./pocketid/PocketIdDatabase.ts"
import { importPocketId } from "./pocketid/PocketIdImport.ts"

const VERSION = "0.0.0"

const Telemetry = Layer.unwrap(
  Effect.map(Settings, ({ otlp }) =>
    Option.match(otlp, {
      onNone: () => Layer.empty,
      onSome: (baseUrl) =>
        QuietTracer.layer.pipe(
          Layer.provideMerge(
            Otlp.layer({
              baseUrl,
              resource: { serviceName: "effect-oidc-product", serviceVersion: VERSION },
            }),
          ),
          Layer.provide(OtlpSerialization.layerJson),
          Layer.provide(FetchHttpClient.layer),
        ),
    }),
  ),
)

const Listening = Layer.unwrap(
  Effect.map(Settings, ({ port }) =>
    HttpRouter.serve(Server.layer).pipe(Layer.provide(BunHttpServer.layer({ port }))),
  ),
)

const serve = Command.make("serve", {}, () =>
  Layer.launch(Listening.pipe(Layer.provide(Telemetry), Layer.provide(Settings.layer))),
).pipe(Command.withDescription("Run the server"))

const importFrom = Command.make(
  "import-pocket-id",
  {
    file: Argument.File("file", { mustExist: true }).pipe(
      Argument.withDescription("A copy of Pocket ID's SQLite database"),
    ),
  },
  Effect.fn(function* () {
    const { clients, groups, notes, passkeys, users } = yield* importPocketId()

    yield* Console.log(
      `moved ${users} people, ${groups} groups, ${passkeys} passkeys and ${clients} apps`,
    )
    yield* Effect.forEach(notes, (note) => Console.log(`- ${note}`), { discard: true })
  }),
).pipe(
  Command.withDescription("Move people, groups, passkeys and apps over from Pocket ID"),
  Command.provide(({ file }) =>
    Layer.merge(PocketIdDatabase.layer(file), Server.layerFoundation).pipe(
      Layer.provideMerge(Settings.layer),
    ),
  ),
)

const DataOnly = Database.layer.pipe(Layer.provide(Settings.layer))

const backUpTo = Command.make(
  "backup",
  {
    file: Argument.File("file").pipe(Argument.withDescription("A new file to write")),
  },
  Effect.fn(function* ({ file }) {
    const count = yield* backUp(file)

    yield* Console.log(`${count} records are in ${file}. Keep the wrapping key as well, elsewhere.`)
  }),
).pipe(Command.withDescription("Write everything that lasts to a file"), Command.provide(DataOnly))

const restoreFrom = Command.make(
  "restore",
  {
    file: Argument.File("file", { mustExist: true }).pipe(
      Argument.withDescription("A file that backup wrote"),
    ),
  },
  Effect.fn(function* ({ file }) {
    const count = yield* restore(file)

    yield* Console.log(`${count} records are back. Everyone has to sign in again.`)
  }),
).pipe(Command.withDescription("Read a backup into an empty database"), Command.provide(DataOnly))

const wrappingKey = Command.make(
  "wrapping-key",
  {},
  Effect.fn(function* () {
    const random = yield* SecureRandom.SecureRandom
    const bytes = yield* random.randomBytes(32)

    yield* Console.log(Base64Url.encode(bytes))
  }),
).pipe(
  Command.withDescription("Print a new key for wrapping the signing keys at rest"),
  Command.provide(BunCrypto.layer),
)

const program = Command.make("effect-oidc-product").pipe(
  Command.withDescription("Sign-in for your apps"),
  Command.withSubcommands([serve, importFrom, backUpTo, restoreFrom, wrappingKey]),
  Command.run({ version: VERSION }),
)

BunRuntime.runMain(program.pipe(Effect.provide(BunServices.layer)))
