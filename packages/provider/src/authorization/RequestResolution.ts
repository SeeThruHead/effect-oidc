import { Effect } from "effect"
import type { Client } from "../client/Client.ts"
import type {
  InvalidRequest,
  InvalidRequestObject,
  InvalidRequestUri,
  ServerError,
} from "../endpoint/OAuthError.ts"
import type { Parameters } from "../endpoint/Parameters.ts"
import * as Feature from "../feature/Feature.ts"

export const PUSHED = "urn:ietf:params:oauth:request_uri:"

export type ResolutionStep = (
  client: Client,
  parameters: Parameters,
  given: Parameters,
) => Effect.Effect<
  Parameters,
  InvalidRequest | InvalidRequestObject | InvalidRequestUri | ServerError
>

export const RequestResolution = Feature.slot<ResolutionStep>("RequestResolution")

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
