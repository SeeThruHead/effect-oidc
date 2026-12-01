import { Context, Effect, Layer } from "effect"
import type { Call } from "../endpoint/Endpoint.ts"
import type { DpopNonceRequired, InvalidDpopProof, ServerError } from "../endpoint/OAuthError.ts"
import type { Parameters } from "../endpoint/Parameters.ts"
import * as Registry from "../registry/Registry.ts"

export type Proven = {
  readonly call: Call
  readonly url: string
  readonly parameters: Parameters
}

export type RequestProof = (
  proven: Proven,
) => Effect.Effect<Parameters, DpopNonceRequired | InvalidDpopProof | ServerError>

export class RequestProofs extends Context.Service<
  RequestProofs,
  Registry.Registry<RequestProof>
>()("@effect-oidc/provider/authorization/RequestProofs") {
  static readonly layer = Layer.effect(RequestProofs, Registry.make<RequestProof>("RequestProofs"))
}

export const proveWith = (proofs: ReadonlyArray<RequestProof>, proven: Proven) =>
  Effect.reduce(
    proofs,
    () => proven.parameters,
    (parameters, proof) => proof({ ...proven, parameters }),
  )
