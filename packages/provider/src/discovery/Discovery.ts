import { Array, Context, Effect, Layer, Record, Schema } from "effect"
import * as Features from "../feature/Features.ts"
import { Jwk } from "effect/jose"
import type { ClaimSet } from "../account/Claims.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { ResponseModes } from "../authorization/ResponseMode.ts"
import { Scopes } from "../account/Scopes.ts"
import { Subjects } from "../account/Subjects.ts"

const PATH = "/.well-known/openid-configuration"

const JWKS_PATH = "/jwks"

const merged = (fields: ReadonlyArray<ClaimSet>): ClaimSet =>
  Array.reduce(fields, Record.empty<string, Schema.Json>(), (all, each) => ({ ...all, ...each }))

const encodeKeys = Schema.encodeEffect(Schema.toCodecJson(Schema.Array(Jwk.PublicJwk)))

export class Discovery extends Context.Service<
  Discovery,
  {
    readonly document: Effect.Effect<ClaimSet>
    readonly keySet: Effect.Effect<ClaimSet>
  }
>()("@effect-oidc/provider/discovery/Discovery") {
  static readonly layer = Layer.effect(
    Discovery,
    Effect.gen(function* () {
      const config = yield* ProviderConfig
      const metadata = yield* Features.view(Endpoint.Metadata)
      const keys = yield* KeyStore
      const modes = yield* Features.view(ResponseModes)
      const scopes = yield* Scopes
      const subjects = yield* Subjects

      const own = Effect.gen(function* () {
        return {
          issuer: config.issuer,
          jwks_uri: `${config.issuer}${JWKS_PATH}`,
          scopes_supported: [...(yield* scopes.names)],
          response_modes_supported: [...(yield* modes.names)],
          subject_types_supported: [...subjects.types],
          id_token_signing_alg_values_supported: [...(yield* keys.algorithms)],
          claims_supported: Array.dedupe(Object.values(config.scopes).flat()),
          claims_parameter_supported: true,
          request_parameter_supported: false,
          request_uri_parameter_supported: false,
          authorization_response_iss_parameter_supported: true,
          ...(config.acrValues.length === 0 ? {} : { acr_values_supported: [...config.acrValues] }),
        }
      })

      const document = Effect.gen(function* () {
        const contributions = yield* Effect.flatMap(metadata.all, (each) => Effect.all(each))
        const base = yield* own

        return merged([base, ...contributions])
      })

      const keySet = keys.published.pipe(
        Effect.flatMap(encodeKeys),
        Effect.map((published) => ({ keys: published })),
        Effect.orDie,
      )

      yield* Features.add(
        Endpoint.features({
          name: "discovery",
          path: PATH,
          methods: ["GET"],
          crossOrigin: true,
          handle: () => Effect.map(document, Endpoint.published),
        }),
      )
      yield* Features.add(
        Endpoint.features({
          name: "jwks",
          path: JWKS_PATH,
          methods: ["GET"],
          crossOrigin: true,
          handle: () => Effect.map(keySet, Endpoint.published),
        }),
      )

      return Discovery.of({ document, keySet })
    }),
  )
}
