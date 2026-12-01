import { Context, Effect, Layer } from "effect"
import type { Client } from "../client/Client.ts"
import type {
  InvalidRequest,
  InvalidRequestObject,
  InvalidRequestUri,
  ServerError,
} from "../endpoint/OAuthError.ts"
import type { Parameters } from "../endpoint/Parameters.ts"
import * as Registry from "../registry/Registry.ts"

export const PUSHED = "urn:ietf:params:oauth:request_uri:"

export type ResolutionStep = (
  client: Client,
  parameters: Parameters,
  given: Parameters,
) => Effect.Effect<
  Parameters,
  InvalidRequest | InvalidRequestObject | InvalidRequestUri | ServerError
>

export class RequestResolution extends Context.Service<
  RequestResolution,
  Registry.Registry<ResolutionStep>
>()("@effect-oidc/provider/authorization/RequestResolution") {
  static readonly layer = Layer.effect(
    RequestResolution,
    Registry.make<ResolutionStep>("RequestResolution"),
  )
}

export const resolveWith = (
  steps: ReadonlyArray<ResolutionStep>,
  client: Client,
  given: Parameters,
) =>
  Effect.reduce(
    steps,
    () => given,
    (resolved, step) => step(client, resolved, given),
  )
