import type { Client } from "@effect-oidc/core/Client"
import { Confirmations } from "@effect-oidc/core/Confirmations"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { InvalidDpopProof, InvalidRequest, TokenNonceRequired } from "@effect-oidc/core/OAuthError"
import { Parameters } from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { RequestExtensions } from "@effect-oidc/core/RequestExtensions"
import { RequestProofs, type RequestProof } from "@effect-oidc/core/RequestProofs"
import { PATH as TOKEN_PATH, TokenChecks, type TokenCheck } from "@effect-oidc/core/TokenEndpoint"
import { TokenRules, type TokenRule } from "@effect-oidc/core/TokenRules"
import { Effect, Layer, Option, Schema } from "effect"
import type { Jwk } from "effect/jose"
import { Nonces } from "./Nonces.ts"
import { Proofs, Thumbprint, algorithms as allAlgorithms } from "./Proofs.ts"

const HEADER = "dpop"

const NAME = "dpop_jkt"

const CONFIRMATION = "jkt"

const decodeDemand = Schema.decodeUnknownOption(
  Schema.Struct({ dpop_bound_access_tokens: Schema.Literal(true) }),
)

const isDemandedBy = (client: Client): boolean => Option.isSome(decodeDemand(client.metadata))

const decodeThumbprint = Schema.decodeEffect(Thumbprint)

const missing = new InvalidDpopProof({ description: "a DPoP proof is required" })

const otherKey = new InvalidDpopProof({ description: "the DPoP proof is by another key" })

export type Options = {
  readonly required?: boolean
  readonly nonces?: boolean
  readonly algorithms?: ReadonlyArray<Jwk.AsymmetricAlgorithm>
}

export const layer = ({
  algorithms = allAlgorithms,
  nonces = false,
  required = false,
}: Options = {}) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const checks = yield* TokenChecks
      const confirmations = yield* Confirmations
      const extensions = yield* RequestExtensions
      const metadata = yield* Endpoint.Metadata
      const proofs = yield* Proofs
      const requestProofs = yield* RequestProofs
      const rules = yield* TokenRules
      const tokenUrl = `${issuer}${TOKEN_PATH}`

      const check: TokenCheck = Effect.fn("Dpop.check")(function* ({ client, presented }) {
        const isRequired = required || isDemandedBy(client)
        if (presented.proofs[HEADER] === undefined && isRequired) return yield* missing
      })

      const rule: TokenRule = Effect.fn("Dpop.rule")(function* ({ client, grant, presented }) {
        const proof = presented.proofs[HEADER]
        const isCode = presented.parameters["grant_type"] === "authorization_code"
        const promised = isCode ? grant.extensions?.[NAME] : undefined
        const isRequired = required || isDemandedBy(client) || promised !== undefined
        if (proof === undefined && isRequired) return yield* missing
        if (proof === undefined) return {}

        const jkt = yield* proofs.verify(proof, { method: "POST", url: tokenUrl })
        if (promised !== undefined && promised !== jkt) return yield* otherKey

        return { bound: { [CONFIRMATION]: jkt } }
      })

      const pushed: RequestProof = Effect.fn("Dpop.pushed")(function* ({ call, parameters, url }) {
        const proof = call.proofs[HEADER]
        if (proof === undefined) return parameters

        const jkt = yield* proofs.verify(proof, { method: call.method, url })
        const promised = parameters[NAME] ?? jkt
        if (promised !== jkt) return yield* otherKey

        return Parameters.make(Object.fromEntries([...Object.entries(parameters), [NAME, jkt]]))
      })

      yield* checks.add("dpop", check)
      yield* rules.add("dpop", rule)
      yield* requestProofs.add("dpop", pushed)
      yield* extensions.add({
        name: NAME,
        asksEveryTime: false,
        describe: () => [],
        read: Effect.fn("Dpop.read")(function* ({ parameters }) {
          const text = parameters[NAME]
          if (text === undefined) return Option.none()

          return yield* Effect.asSome(
            Effect.mapError(
              decodeThumbprint(text),
              () => new InvalidRequest({ description: "dpop_jkt is not a key thumbprint" }),
            ),
          )
        }),
      })
      yield* confirmations.registry.add(CONFIRMATION, {
        scheme: "DPoP",
        confirms: Effect.fn("Dpop.confirms")(function* (value, { call, token, url }) {
          const proof = call.proofs[HEADER]
          if (proof === undefined) return false

          return yield* proofs.verify(proof, { method: call.method, url, token }).pipe(
            Effect.map((jkt) => jkt === value),
            Effect.catchTags({
              InvalidDpopProof: () => Effect.succeed(false),
              DpopNonceRequired: ({ description, nonce }) =>
                new TokenNonceRequired({ description, nonce }),
            }),
          )
        }),
      })
      yield* metadata.add(
        "dpop",
        Effect.succeed({ dpop_signing_alg_values_supported: [...algorithms] }),
      )
    }),
  ).pipe(
    Layer.provide(Proofs.layer(algorithms)),
    Layer.provide(nonces ? Nonces.layer : Nonces.layerOff),
  )
