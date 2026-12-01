import * as QuietTracer from "@effect-oidc/provider/http/QuietTracer"
import { BunCrypto, BunHttpServer, BunRuntime, BunServices } from "@effect/platform-bun"
import { Console, Effect, Layer, Option } from "effect"
import { Command, Prompt } from "effect/cli"
import { Kdf, Password, SecureRandom } from "effect/crypto"
import { Base64Url } from "effect/encoding"
import { FetchHttpClient, HttpRouter } from "effect/http"
import { Otlp, OtlpSerialization } from "effect/observability"
import * as Server from "./Server.ts"
import { Settings } from "./Settings.ts"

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
              resource: { serviceName: "effect-oidc", serviceVersion: VERSION },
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
).pipe(Command.withDescription("Run the provider"))

const hashPassword = Command.make(
  "hash-password",
  {},
  Effect.fn(function* () {
    const passwords = yield* Password.Password
    const password = yield* Prompt.run(Prompt.Password({ message: "Password" }))
    const hash = yield* passwords.hash(password)

    yield* Console.log(hash)
  }),
).pipe(
  Command.withDescription("Print the hash of a password, for a user in the config file"),
  Command.provide(
    Password.layer({ algorithm: Kdf.argon2id() }).pipe(Layer.provide(BunCrypto.layer)),
  ),
)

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

const program = Command.make("effect-oidc").pipe(
  Command.withDescription("An OpenID Connect provider"),
  Command.withSubcommands([serve, hashPassword, wrappingKey]),
  Command.run({ version: VERSION }),
)

BunRuntime.runMain(program.pipe(Effect.provide(BunServices.layer)))
