import { AuthorizationCompletions } from "@effect-oidc/core/Authorization"
import { AuthorizationEndpoint } from "@effect-oidc/core/AuthorizationEndpoint"
import type { Client } from "@effect-oidc/core/Client"
import { ClientAuthentication } from "@effect-oidc/core/ClientAuthentication"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { ClientId, SecretHash } from "@effect-oidc/core/Ids"
import { InvalidRequest, InvalidRequestUri, orServerError } from "@effect-oidc/core/OAuthError"
import { Parameters } from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { RequestExtensions } from "@effect-oidc/core/RequestExtensions"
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

const NAME = "pushed"

const REFERENCE = "effect-oidc:pushed"

const LIFETIME = Duration.seconds(60)

const unkept = new Set(["client_secret", "client_assertion", "client_assertion_type", REFERENCE])

const Pushed = Schema.Struct({
  client: ClientId,
  parameters: Parameters,
  expiresAt: Schema.DateTimeUtc,
})

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ require_pushed_authorization_requests: Schema.Literal(true) }),
)

const decodeReference = Schema.decodeUnknownOption(SecretHash)

const withParameter = (parameters: Parameters, name: string, value: string): Parameters =>
  Parameters.make(Object.fromEntries([...Object.entries(parameters), [name, value]]))

const without = (parameters: Parameters, names: ReadonlySet<string>): Parameters =>
  Parameters.make(
    Object.fromEntries(Object.entries(parameters).filter(([name]) => !names.has(name))),
  )

const requestOf = (client: Client, presented: Parameters): Parameters =>
  withParameter(without(presented, unkept), "client_id", client.id)

const invalidUri = new InvalidRequestUri({ description: "request_uri is not known here" })

const usedUri = new InvalidRequestUri({ description: "request_uri has been used" })

const mustPush = new InvalidRequest({ description: "the request must be pushed" })

export type Options = { readonly required?: boolean }

export const layer = ({ required = false }: Options = {}) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const { issuer, lifetimes } = yield* ProviderConfig
      const authentication = yield* ClientAuthentication
      const authorization = yield* AuthorizationEndpoint
      const completions = yield* AuthorizationCompletions
      const extensions = yield* RequestExtensions
      const proofs = yield* RequestProofs
      const resolution = yield* RequestResolution
      const secrets = yield* Secrets
      const table = yield* Table.make("pushed-requests", Pushed)
      const url = `${issuer}${PATH}`

      const isRequiredOf = (client: Client): boolean =>
        required || Option.isSome(decodeSettings(client.metadata))

      const pushedAt = Effect.fnUntraced(function* (client: Client, uri: string) {
        const key = yield* secrets.hash(uri.slice(PUSHED.length))
        const found = yield* table.find(key)
        const now = yield* DateTime.now
        const usable = found.pipe(
          Option.filter((pushed) => pushed.client === client.id),
          Option.filter(({ expiresAt }) => DateTime.isLessThan(now, expiresAt)),
        )
        if (Option.isNone(usable)) return yield* invalidUri

        return withParameter(usable.value.parameters, REFERENCE, key)
      }, orServerError)

      const step: ResolutionStep = Effect.fn("PushedRequests.resolve")(
        function* (client, parameters, given) {
          const uri = given["request_uri"]
          if (uri?.startsWith(PUSHED)) return yield* pushedAt(client, uri)
          if (isRequiredOf(client)) return yield* mustPush

          return without(parameters, new Set([REFERENCE]))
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
        const proven = yield* proveWith(all, { call, url, parameters: asked })
        const parameters = without(proven, unkept)
        yield* authorization.validate(client, parameters)
        const now = yield* DateTime.now
        const expiresAt = DateTime.addDuration(now, LIFETIME)
        const secret = yield* secrets.mint((text) => text)
        const key = yield* secrets.hash(secret)
        yield* table.insert(
          key,
          { client: client.id, parameters, expiresAt },
          { expiresAt: DateTime.addDuration(expiresAt, lifetimes.interaction) },
        )

        return Endpoint.answer({
          _tag: "Created",
          body: { request_uri: `${PUSHED}${secret}`, expires_in: Duration.toSeconds(LIFETIME) },
        })
      }, orServerError)

      yield* resolution.add(NAME, step)
      yield* extensions.add({
        name: NAME,
        asksEveryTime: false,
        describe: () => [],
        read: ({ parameters }) => Effect.succeed(Option.fromUndefinedOr(parameters[REFERENCE])),
      })
      yield* completions.add(
        NAME,
        Effect.fn("PushedRequests.complete")(function* ({ request }) {
          const reference = decodeReference(request.extensions?.[NAME])
          if (Option.isNone(reference)) return

          const isFirst = yield* table.remove(reference.value)
          if (!isFirst) return yield* usedUri
        }, orServerError),
      )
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
