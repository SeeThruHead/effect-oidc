import { BunHttpServer, BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect, Layer, Option } from "effect"
import { FetchHttpClient, HttpRouter } from "effect/http"
import { Otlp, OtlpSerialization } from "effect/observability"
import * as Server from "./app/Server.ts"
import { Settings } from "./app/Settings.ts"

const Telemetry = Layer.unwrap(
  Effect.map(Settings, ({ otlp }) =>
    Option.match(otlp, {
      onNone: () => Layer.empty,
      onSome: (baseUrl) =>
        Otlp.layer({ baseUrl, resource: { serviceName: "effect-oidc-product" } }).pipe(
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

BunRuntime.runMain(
  Layer.launch(
    Listening.pipe(
      Layer.provide(Telemetry),
      Layer.provide(Settings.layer),
      Layer.provide(BunServices.layer),
    ),
  ),
)
