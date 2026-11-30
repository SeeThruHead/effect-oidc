import { Context, Layer, type Effect } from "effect"
import type { Reply } from "./Endpoint.ts"
import type { Grant } from "./Grant.ts"
import type { OAuthError, ServerError } from "./OAuthError.ts"
import * as Registry from "./Registry.ts"

export type Continuation = {
  readonly granted: (key: string, grant: Grant) => Effect.Effect<Reply, ServerError>
  readonly refused: (key: string, error: OAuthError) => Effect.Effect<Reply>
}

export class Continuations extends Context.Service<
  Continuations,
  Registry.Registry<Continuation>
>()("@effect-oidc/core/Continuations") {
  static readonly layer = Layer.effect(Continuations, Registry.make<Continuation>("Continuations"))
}
