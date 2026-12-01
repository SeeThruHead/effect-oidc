import { Context, Layer, type Effect } from "effect"
import type { Reply } from "../endpoint/Endpoint.ts"
import type { Grant } from "../grant/Grant.ts"
import type { OAuthError, ServerError } from "../endpoint/OAuthError.ts"
import * as Registry from "../registry/Registry.ts"

export type Continuation = {
  readonly granted: (key: string, grant: Grant) => Effect.Effect<Reply, ServerError>
  readonly refused: (key: string, error: OAuthError) => Effect.Effect<Reply>
}

export class Continuations extends Context.Service<
  Continuations,
  Registry.Registry<Continuation>
>()("@effect-oidc/provider/authorization/Continuations") {
  static readonly layer = Layer.effect(Continuations, Registry.make<Continuation>("Continuations"))
}
