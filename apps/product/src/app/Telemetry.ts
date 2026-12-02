import * as QuietTracer from "@effect-oidc/provider/http/QuietTracer"
import { Effect, Layer, Option } from "effect"
import { FetchHttpClient } from "effect/http"
import { Otlp, OtlpSerialization } from "effect/observability"
import { Settings } from "./Settings.ts"

export const VERSION = "0.0.0"

export const layer = Layer.unwrap(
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
