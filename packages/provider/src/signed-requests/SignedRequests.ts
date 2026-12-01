import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import * as ClientJwt from "../client-documents/ClientJwt.ts"
import type { Client } from "../client/Client.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { isType } from "../internal/MediaType.ts"
import { InvalidRequest, InvalidRequestObject, InvalidRequestUri } from "../endpoint/OAuthError.ts"
import { Parameters, isRepeatable, joined } from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import {
  PUSHED,
  RequestResolution,
  type ResolutionStep,
} from "../authorization/RequestResolution.ts"
import { WebUrl } from "../identifier/Uris.ts"
import {
  Context,
  Array,
  DateTime,
  Duration,
  Effect,
  Option,
  Predicate,
  Record,
  Schema,
} from "effect"
import { Jwk, Jwt } from "effect/jose"

const TYPE = "oauth-authz-req+jwt"

const SKEW_SECONDS = 10

const Settings = Schema.Struct({
  request_uris: Schema.optionalKey(Schema.Array(Schema.String)),
  request_object_signing_alg: Schema.optionalKey(Jwk.AsymmetricAlgorithm),
})

const decodeSettings = Schema.decodeUnknownOption(Settings)

const decodeDemand = Schema.decodeUnknownOption(
  Schema.Struct({ require_signed_request_object: Schema.Literal(true) }),
)

const decodeUrl = Schema.decodeUnknownEffect(WebUrl)

const encodeJson = Schema.encodeEffect(Schema.fromJsonString(Schema.Json))

const decodeRegistered = Schema.decodeUnknownEffect(
  Schema.Struct({
    iss: Schema.optionalKey(Schema.String),
    sub: Schema.optionalKey(Schema.String),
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

const mustSign = new InvalidRequest({ description: "the request must be a signed object" })

const settingsOf = (client: Client): typeof Settings.Type =>
  Option.getOrElse(decodeSettings(client.metadata), () => ({}))

type Algorithms = ReadonlyArray<Jwk.AsymmetricAlgorithm>

const allowedFor = (client: Client, offered: Algorithms): Algorithms => {
  const wanted = settingsOf(client).request_object_signing_alg

  return offered.filter((algorithm) => wanted === undefined || algorithm === wanted)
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

  return nbf === undefined || nbf <= now + SKEW_SECONDS
}

const isShort = (
  now: number,
  { aud, exp, nbf }: Registered,
  longest: Duration.Duration | undefined,
): boolean => {
  if (longest === undefined) return true
  if (aud === undefined || exp === undefined || nbf === undefined) return false

  const seconds = Duration.toSeconds(longest)

  return exp - nbf <= seconds && nbf >= now - seconds
}

const standsAlone = (client: Client, type: string | undefined, registered: Registered): boolean => {
  if (registered.client_id === undefined || registered.sub === client.id) return false

  return type === undefined || isType(type, TYPE) || isType(type, "JWT")
}

const isTexts = Schema.is(Schema.Array(Schema.String))

const asText = (name: string, value: Schema.Json) => {
  if (Predicate.isString(value)) return Effect.succeed(value)
  if (isRepeatable(name) && isTexts(value)) return Effect.succeed(joined(value))

  return encodeJson(value)
}

type Outside = "Ignored" | "Kept"

const keptFrom = (outside: Outside, parameters: Parameters) =>
  outside === "Ignored" ? [] : Object.entries(parameters).filter(([name]) => !carriers.has(name))

export type Options = {
  readonly outside?: Outside
  readonly required?: boolean
  readonly algorithms?: Algorithms
  readonly longest?: Duration.Duration
}

export class SignedRequests extends Context.Service<SignedRequests, Feature>()(
  "@effect-oidc/provider/signed-requests/SignedRequests",
) {
  static readonly layer = ({
    algorithms = ClientJwt.algorithms,
    longest,
    outside = "Kept",
    required = false,
  }: Options = {}) =>
    Features.layer(
      SignedRequests,
      Effect.gen(function* () {
        const { issuer } = yield* ProviderConfig
        const documents = yield* ClientDocuments
        const verifyJwt = yield* ClientJwt.makeVerifier

        const isRequiredOf = (client: Client): boolean =>
          required || Option.isSome(decodeDemand(client.metadata))

        const fits = Effect.fnUntraced(function* (
          client: Client,
          token: string,
          registered: Registered,
          parameters: Parameters,
        ) {
          if (outside === "Kept")
            return agrees(registered.response_type, parameters["response_type"])

          const { protectedHeader } = yield* Jwt.decodeUnverified(token)

          return standsAlone(client, protectedHeader.typ, registered)
        })

        const opened = Effect.fn("SignedRequests.opened")(
          function* (client: Client, parameters: Parameters, token: string) {
            const claims = yield* verifyJwt(client, token, allowedFor(client, algorithms))
            const registered = yield* decodeRegistered(claims)
            const now = yield* Effect.map(DateTime.now, (at) => DateTime.toEpochMillis(at) / 1000)
            const isFitting = yield* fits(client, token, registered, parameters)
            if (!isFitting || !isFor(client, issuer, registered)) return yield* invalidObject
            if (!isTimely(now, registered)) return yield* invalidObject
            if (!isShort(now, registered, longest)) return yield* invalidObject
            if (Object.keys(claims).some((name) => carriers.has(name))) return yield* invalidObject

            const carried = Record.filter(claims, (_, name) => !registeredNames.has(name))
            const values = yield* Effect.forEach(
              Record.toEntries(carried),
              Effect.fnUntraced(function* ([name, value]) {
                return [name, yield* asText(name, value)] as const
              }),
            )

            return Parameters.make(
              Object.fromEntries([...keptFrom(outside, parameters), ...values]),
            )
          },
          Effect.mapError(() => invalidObject),
        )

        const fetched = Effect.fn("SignedRequests.fetched")(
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

        const step: ResolutionStep = Effect.fn("SignedRequests.resolve")(
          function* (client, parameters, given) {
            const { request, request_uri } = given
            if (request_uri?.startsWith(PUSHED)) return parameters
            if (request !== undefined && request_uri !== undefined) return yield* invalidObject
            if (request !== undefined) return yield* opened(client, parameters, request)
            if (request_uri === undefined && isRequiredOf(client)) return yield* mustSign
            if (request_uri === undefined) return parameters

            const token = yield* fetched(client, request_uri)

            return yield* opened(client, parameters, token.trim())
          },
        )

        return [
          RequestResolution.entry("request_object", step),
          Endpoint.Metadata.entry(
            "request_object",
            Effect.succeed({
              request_parameter_supported: true,
              request_uri_parameter_supported: true,
              require_request_uri_registration: true,
              require_signed_request_object: required,
              request_object_signing_alg_values_supported: [...algorithms],
            }),
          ),
        ]
      }),
    )
}
