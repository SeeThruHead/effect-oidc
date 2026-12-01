import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import type { Client } from "../client/Client.ts"
import { ConfirmationKinds } from "../token/Confirmations.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { InvalidDpopProof, InvalidRequest, TokenNonceRequired } from "../endpoint/OAuthError.ts"
import { Parameters } from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { extensionEntry } from "../authorization/RequestExtensions.ts"
import { RequestProofs, type RequestProof } from "../authorization/RequestProofs.ts"
import { PATH as TOKEN_PATH, TokenChecks, type TokenCheck } from "../token/TokenEndpoint.ts"
import { TokenRules, type TokenRule } from "../token/TokenRules.ts"
import { Context, Effect, Layer, Option, Schema } from "effect"
import type { Jwk } from "effect/jose"
import { Nonces } from "./internal/Nonces.ts"
import { Proofs, Thumbprint, algorithms as allAlgorithms } from "./internal/Proofs.ts"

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

export class KeyBoundTokens extends Context.Service<KeyBoundTokens, Feature>()(
  "@effect-oidc/provider/key-bound-tokens/KeyBoundTokens",
) {
  static readonly layer = ({
    algorithms = allAlgorithms,
    nonces = false,
    required = false,
  }: Options = {}) =>
    Features.layer(
      KeyBoundTokens,
      Effect.gen(function* () {
        const { issuer } = yield* ProviderConfig
        const proofs = yield* Proofs
        const tokenUrl = `${issuer}${TOKEN_PATH}`

        const check: TokenCheck = Effect.fn("KeyBoundTokens.check")(function* ({
          client,
          presented,
        }) {
          const isRequired = required || isDemandedBy(client)
          if (presented.proofs[HEADER] === undefined && isRequired) return yield* missing
        })

        const rule: TokenRule = Effect.fn("KeyBoundTokens.rule")(function* ({
          client,
          grant,
          presented,
        }) {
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

        const pushed: RequestProof = Effect.fn("KeyBoundTokens.pushed")(function* ({
          call,
          parameters,
          url,
        }) {
          const proof = call.proofs[HEADER]
          if (proof === undefined) return parameters

          const jkt = yield* proofs.verify(proof, { method: call.method, url })
          const promised = parameters[NAME] ?? jkt
          if (promised !== jkt) return yield* otherKey

          return Parameters.make(Object.fromEntries([...Object.entries(parameters), [NAME, jkt]]))
        })

        return [
          TokenChecks.entry("dpop", check),
          TokenRules.entry("dpop", rule),
          RequestProofs.entry("dpop", pushed),
          extensionEntry({
            name: NAME,
            asksEveryTime: false,
            describe: () => [],
            read: Effect.fn("KeyBoundTokens.read")(function* ({ parameters }) {
              const text = parameters[NAME]
              if (text === undefined) return Option.none()

              return yield* Effect.asSome(
                Effect.mapError(
                  decodeThumbprint(text),
                  () => new InvalidRequest({ description: "dpop_jkt is not a key thumbprint" }),
                ),
              )
            }),
          }),
          ConfirmationKinds.entry(CONFIRMATION, {
            scheme: "DPoP",
            confirms: Effect.fn("KeyBoundTokens.confirms")(function* (value, { call, token, url }) {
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
          }),
          Endpoint.Metadata.entry(
            "dpop",
            Effect.succeed({ dpop_signing_alg_values_supported: [...algorithms] }),
          ),
        ]
      }),
    ).pipe(
      Layer.provide(Proofs.layer(algorithms)),
      Layer.provide(nonces ? Nonces.layer : Nonces.layerOff),
    )
}
