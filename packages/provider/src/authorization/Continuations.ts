import type { Effect } from "effect"
import type { Reply } from "../endpoint/Endpoint.ts"
import type { Grant } from "../grant/Grant.ts"
import type { OAuthError, ServerError } from "../endpoint/OAuthError.ts"
import * as Feature from "../feature/Feature.ts"

export type Continuation = {
  readonly granted: (key: string, grant: Grant) => Effect.Effect<Reply, ServerError>
  readonly refused: (key: string, error: OAuthError) => Effect.Effect<Reply>
}

export const Continuations = Feature.slot<Continuation>("Continuations")
