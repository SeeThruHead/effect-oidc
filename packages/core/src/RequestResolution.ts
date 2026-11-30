import { Context, Effect, Layer } from "effect"
import type { Client } from "./Client.ts"
import type { InvalidRequestObject, InvalidRequestUri, ServerError } from "./OAuthError.ts"
import type { Parameters } from "./Parameters.ts"
import * as Registry from "./Registry.ts"

export type ResolutionStep = (
  client: Client,
  parameters: Parameters,
) => Effect.Effect<Parameters, InvalidRequestObject | InvalidRequestUri | ServerError>

export class RequestResolution extends Context.Service<
  RequestResolution,
  Registry.Registry<ResolutionStep>
>()("@effect-oidc/core/RequestResolution") {
  static readonly layer = Layer.effect(
    RequestResolution,
    Registry.make<ResolutionStep>("RequestResolution"),
  )
}
