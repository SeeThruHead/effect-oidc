import { Effect } from "effect"
import type { Call } from "../endpoint/Endpoint.ts"
import type { DpopNonceRequired, InvalidDpopProof, ServerError } from "../endpoint/OAuthError.ts"
import type { Parameters } from "../endpoint/Parameters.ts"
import * as Feature from "../feature/Feature.ts"

export type Proven = {
  readonly call: Call
  readonly url: string
  readonly parameters: Parameters
}

export type RequestProof = (
  proven: Proven,
) => Effect.Effect<Parameters, DpopNonceRequired | InvalidDpopProof | ServerError>

export const RequestProofs = Feature.slot<RequestProof>("RequestProofs")

export const proveWith = (proofs: ReadonlyArray<RequestProof>, proven: Proven) =>
  Effect.reduce(
    proofs,
    () => proven.parameters,
    (parameters, proof) => proof({ ...proven, parameters }),
  )
