import * as ClientJwt from "@effect-oidc/client-documents/ClientJwt"
import type { Client } from "@effect-oidc/core/Client"
import { ClientAuthentication, type Method } from "@effect-oidc/core/ClientAuthentication"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Secrets } from "@effect-oidc/core/Secrets"
import * as Table from "@effect-oidc/core/Table"
import { Array, DateTime, Effect, Layer, Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { Jwk } from "effect/jose"

const NAME = "private_key_jwt"

const TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

const SKEW_SECONDS = 30

const LONGEST_SECONDS = 3600

const Audience = Schema.Union([Schema.String, Schema.Array(Schema.String)])

const decodeAssertion = Schema.decodeUnknownEffect(
  Schema.Struct({
    iss: Schema.String,
    sub: Schema.String,
    aud: Audience,
    exp: Schema.Finite,
    jti: Schema.NonEmptyString,
    nbf: Schema.optionalKey(Schema.Finite),
  }),
)
type Assertion = Effect.Success<ReturnType<typeof decodeAssertion>>

const decodeSubject = Schema.decodeUnknownOption(
  Schema.fromJsonString(Schema.Struct({ sub: Schema.String })),
)

const decodeAlgorithm = Schema.decodeUnknownOption(
  Schema.Struct({ token_endpoint_auth_signing_alg: Jwk.AsymmetricAlgorithm }),
)

const subjectOf = (token: string): Option.Option<string> => {
  const payload = Result.getSuccess(Base64Url.decodeString(token.split(".")[1] ?? ""))

  return Option.map(Option.flatMap(payload, decodeSubject), ({ sub }) => sub)
}

const allowedFor = (client: Client) =>
  Option.match(decodeAlgorithm(client.metadata), {
    onNone: () => ClientJwt.algorithms,
    onSome: (settings) => [settings.token_endpoint_auth_signing_alg],
  })

const isFor = (client: Client, audiences: ReadonlyArray<string>, assertion: Assertion): boolean => {
  if (assertion.iss !== client.id || assertion.sub !== client.id) return false

  return Array.ensure(assertion.aud).some((audience) => audiences.includes(audience))
}

const isTimely = (now: number, { exp, nbf }: Assertion): boolean => {
  if (exp <= now - SKEW_SECONDS || exp > now + LONGEST_SECONDS) return false

  return nbf === undefined || nbf <= now + SKEW_SECONDS
}

const isOurs = (client: Client): boolean =>
  client.authentication._tag === "Confidential" && client.authentication.method === NAME

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { issuer } = yield* ProviderConfig
    const authentication = yield* ClientAuthentication
    const metadata = yield* Endpoint.Metadata
    const endpoints = yield* Endpoint.Endpoints
    const secrets = yield* Secrets
    const used = yield* Table.make("client-assertions", Schema.Struct({}))
    const verifyJwt = yield* ClientJwt.makeVerifier

    const audiences = Effect.map(endpoints.all, (installed) => [
      issuer,
      ...installed.map(({ path }) => `${issuer}${path}`),
    ])

    const isFirstUse = Effect.fnUntraced(function* (client: Client, assertion: Assertion) {
      const key = yield* secrets.hash(`${client.id} ${assertion.jti}`)
      const expiresAt = DateTime.add(DateTime.fromEpochSeconds(assertion.exp), {
        seconds: SKEW_SECONDS,
      })

      return yield* used.insert(key, {}, { expiresAt })
    })

    const accepts = Effect.fn("ClientAssertion.accepts")(
      function* (client: Client, token: string) {
        if (!isOurs(client)) return false

        const claims = yield* verifyJwt(client, token, allowedFor(client))
        const assertion = yield* decodeAssertion(claims)
        const now = yield* DateTime.now
        const ours = yield* audiences
        if (!isFor(client, ours, assertion)) return false
        if (!isTimely(DateTime.toEpochMillis(now) / 1000, assertion)) return false

        return yield* isFirstUse(client, assertion)
      },
      Effect.catch((error) => Effect.as(Effect.logDebug(error), false)),
    )

    const method: Method = {
      claim: ({ parameters }) => {
        const token = parameters["client_assertion"]
        if (token === undefined || parameters["client_assertion_type"] !== TYPE)
          return Option.none()

        return Option.map(subjectOf(token), (client) => ({
          client,
          verify: (found) => accepts(found, token),
        }))
      },
    }

    yield* authentication.methods.add(NAME, method)
    yield* metadata.add(
      "client_assertion",
      Effect.succeed({
        token_endpoint_auth_signing_alg_values_supported: [...ClientJwt.algorithms],
      }),
    )
  }),
)
