import { AuthorizationEndpoint } from "@effect-oidc/core/AuthorizationEndpoint"
import type { Client } from "@effect-oidc/core/Client"
import { ClientAuthentication } from "@effect-oidc/core/ClientAuthentication"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { ClientId } from "@effect-oidc/core/Ids"
import { InvalidRequest, InvalidRequestUri, orServerError } from "@effect-oidc/core/OAuthError"
import { Parameters } from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { RequestProofs, proveWith } from "@effect-oidc/core/RequestProofs"
import {
  PUSHED,
  RequestResolution,
  resolveWith,
  type ResolutionStep,
} from "@effect-oidc/core/RequestResolution"
import { Secrets } from "@effect-oidc/core/Secrets"
import * as Table from "@effect-oidc/core/Table"
import { presentedBy } from "@effect-oidc/core/TokenEndpoint"
import { DateTime, Duration, Effect, Layer, Option, Schema } from "effect"

const PATH = "/par"

const LIFETIME = Duration.seconds(60)

const credentials = new Set(["client_secret", "client_assertion", "client_assertion_type"])

const Pushed = Schema.Struct({
  client: ClientId,
  parameters: Parameters,
  expiresAt: Schema.DateTimeUtc,
})

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ require_pushed_authorization_requests: Schema.Literal(true) }),
)

const requestOf = (client: Client, presented: Parameters): Parameters => {
  const given = Object.entries(presented).filter(([name]) => !credentials.has(name))

  return Parameters.make(Object.fromEntries([...given, ["client_id", client.id]]))
}

const invalidUri = new InvalidRequestUri({ description: "request_uri is not known here" })

const mustPush = new InvalidRequest({ description: "the request must be pushed" })

export type Options = { readonly required?: boolean }

export const layer = ({ required = false }: Options = {}) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const authentication = yield* ClientAuthentication
      const authorization = yield* AuthorizationEndpoint
      const proofs = yield* RequestProofs
      const resolution = yield* RequestResolution
      const secrets = yield* Secrets
      const table = yield* Table.makeSecret("pushed-requests", Pushed)
      const url = `${issuer}${PATH}`

      const isRequiredOf = (client: Client): boolean =>
        required || Option.isSome(decodeSettings(client.metadata))

      const taken = Effect.fnUntraced(function* (client: Client, uri: string) {
        const secret = uri.slice(PUSHED.length)
        const found = yield* table.find(secret)
        const won = yield* table.remove(secret)
        const now = yield* DateTime.now
        const usable = found.pipe(
          Option.filter((pushed) => won && pushed.client === client.id),
          Option.filter(({ expiresAt }) => DateTime.isLessThan(now, expiresAt)),
        )
        if (Option.isNone(usable)) return yield* invalidUri

        return usable.value.parameters
      }, orServerError)

      const step: ResolutionStep = Effect.fn("PushedRequests.resolve")(
        function* (client, parameters, given) {
          const uri = given["request_uri"]
          if (uri?.startsWith(PUSHED)) return yield* taken(client, uri)
          if (isRequiredOf(client)) return yield* mustPush

          return parameters
        },
      )

      const resolved = Effect.fnUntraced(function* (client: Client, given: Parameters) {
        const steps = yield* resolution.all
        const others = steps.filter((each) => each !== step)

        return yield* resolveWith(others, client, given)
      })

      const push = Effect.fn("PushedRequests.push")(function* (call: Endpoint.Call) {
        const presented = yield* presentedBy(call)
        const client = yield* authentication.authenticate(presented)
        if (presented.parameters["request_uri"] !== undefined)
          return yield* new InvalidRequest({ description: "request_uri cannot be pushed" })

        const asked = yield* resolved(client, requestOf(client, presented.parameters))
        const all = yield* proofs.all
        const parameters = yield* proveWith(all, { call, url, parameters: asked })
        yield* authorization.validate(client, parameters)
        const now = yield* DateTime.now
        const expiresAt = DateTime.addDuration(now, LIFETIME)
        const secret = yield* secrets.mint((text) => text)
        yield* table.insert(secret, { client: client.id, parameters, expiresAt }, { expiresAt })

        return Endpoint.answer({
          _tag: "Created",
          body: { request_uri: `${PUSHED}${secret}`, expires_in: Duration.toSeconds(LIFETIME) },
        })
      }, orServerError)

      yield* resolution.add("pushed", step)
      yield* Endpoint.install(
        {
          name: "pushed_authorization_request",
          path: PATH,
          methods: ["POST"],
          crossOrigin: true,
          handle: (call) =>
            Effect.catch(push(call), (error) => Effect.succeed(Endpoint.failed("Basic")(error))),
        },
        Effect.succeed({
          pushed_authorization_request_endpoint: url,
          require_pushed_authorization_requests: required,
        }),
      )
    }),
  )
