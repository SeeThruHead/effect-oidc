import { ClientDocuments } from "@effect-oidc/client-documents/ClientDocuments"
import * as ClientJwt from "@effect-oidc/client-documents/ClientJwt"
import type { Client } from "@effect-oidc/core/Client"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { InvalidRequestObject, InvalidRequestUri } from "@effect-oidc/core/OAuthError"
import { Parameters } from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { PUSHED, RequestResolution, type ResolutionStep } from "@effect-oidc/core/RequestResolution"
import { WebUrl } from "@effect-oidc/core/Uris"
import { Array, DateTime, Effect, Layer, Option, Predicate, Record, Schema } from "effect"
import { Jwk } from "effect/jose"

const Settings = Schema.Struct({
  request_uris: Schema.optionalKey(Schema.Array(Schema.String)),
  request_object_signing_alg: Schema.optionalKey(Jwk.AsymmetricAlgorithm),
})

const decodeSettings = Schema.decodeUnknownOption(Settings)

const decodeUrl = Schema.decodeUnknownEffect(WebUrl)

const encodeJson = Schema.encodeEffect(Schema.fromJsonString(Schema.Json))

const decodeRegistered = Schema.decodeUnknownEffect(
  Schema.Struct({
    iss: Schema.optionalKey(Schema.String),
    aud: Schema.optionalKey(Schema.Union([Schema.String, Schema.Array(Schema.String)])),
    exp: Schema.optionalKey(Schema.Finite),
    nbf: Schema.optionalKey(Schema.Finite),
    client_id: Schema.optionalKey(Schema.String),
    response_type: Schema.optionalKey(Schema.String),
  }),
)
type Registered = Effect.Success<ReturnType<typeof decodeRegistered>>

const registeredNames = new Set(["iss", "aud", "exp", "nbf", "iat", "jti", "sub"])

const carriers = new Set(["request", "request_uri"])

const invalidObject = new InvalidRequestObject({ description: "the request object is not valid" })

const settingsOf = (client: Client): typeof Settings.Type =>
  Option.getOrElse(decodeSettings(client.metadata), () => ({}))

const allowedFor = (client: Client) => {
  const algorithm = settingsOf(client).request_object_signing_alg

  return algorithm === undefined ? ClientJwt.algorithms : [algorithm]
}

const agrees = (claim: string | undefined, expected: string | undefined): boolean =>
  claim === undefined || claim === expected

const isFor = (client: Client, issuer: string, registered: Registered): boolean => {
  if (!agrees(registered.iss, client.id) || !agrees(registered.client_id, client.id)) return false
  if (registered.aud === undefined) return true

  return Array.ensure(registered.aud).includes(issuer)
}

const isTimely = (now: number, { exp, nbf }: Registered): boolean => {
  if (exp !== undefined && exp <= now) return false

  return nbf === undefined || nbf <= now
}

const asText = (value: Schema.Json) =>
  Predicate.isString(value) ? Effect.succeed(value) : encodeJson(value)

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { issuer } = yield* ProviderConfig
    const documents = yield* ClientDocuments
    const resolution = yield* RequestResolution
    const metadata = yield* Endpoint.Metadata
    const verifyJwt = yield* ClientJwt.makeVerifier

    const opened = Effect.fn("RequestObject.opened")(
      function* (client: Client, parameters: Parameters, token: string) {
        const claims = yield* verifyJwt(client, token, allowedFor(client))
        const registered = yield* decodeRegistered(claims)
        const now = yield* DateTime.now
        if (!isFor(client, issuer, registered)) return yield* invalidObject
        if (!isTimely(DateTime.toEpochMillis(now) / 1000, registered)) return yield* invalidObject
        if (!agrees(registered.response_type, parameters["response_type"]))
          return yield* invalidObject

        const carried = Record.filter(claims, (_, name) => !registeredNames.has(name))
        const given = Object.entries(parameters).filter(([name]) => !carriers.has(name))
        const values = yield* Effect.forEach(
          Record.toEntries(carried),
          Effect.fnUntraced(function* ([name, value]) {
            return [name, yield* asText(value)] as const
          }),
        )

        return Parameters.make(Object.fromEntries([...given, ...values]))
      },
      Effect.mapError(() => invalidObject),
    )

    const fetched = Effect.fn("RequestObject.fetched")(
      function* (client: Client, uri: string) {
        const known = settingsOf(client).request_uris ?? []
        if (!known.includes(uri))
          return yield* new InvalidRequestUri({ description: "request_uri is not registered" })

        const url = yield* decodeUrl(uri)

        return yield* documents.text(url)
      },
      Effect.mapError(
        () => new InvalidRequestUri({ description: "request_uri could not be used" }),
      ),
    )

    const step: ResolutionStep = Effect.fn("RequestObject.resolve")(function* (client, parameters) {
      const { request, request_uri } = parameters
      if (request_uri?.startsWith(PUSHED)) return parameters
      if (request !== undefined && request_uri !== undefined) return yield* invalidObject
      if (request !== undefined) return yield* opened(client, parameters, request)
      if (request_uri === undefined) return parameters

      const token = yield* fetched(client, request_uri)

      return yield* opened(client, parameters, token.trim())
    })

    yield* resolution.add("request_object", step)
    yield* metadata.add(
      "request_object",
      Effect.succeed({
        request_parameter_supported: true,
        request_uri_parameter_supported: true,
        require_request_uri_registration: true,
        request_object_signing_alg_values_supported: [...ClientJwt.algorithms],
      }),
    )
  }),
)
