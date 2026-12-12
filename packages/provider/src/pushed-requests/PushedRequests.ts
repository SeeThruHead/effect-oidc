import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { AuthorizationCompletions } from "../authorization/Authorization.ts"
import { AuthorizationEndpoint } from "../authorization/AuthorizationEndpoint.ts"
import type { Client } from "../client/Client.ts"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { ClientId, SecretHash } from "../identifier/Ids.ts"
import { InvalidRequest, InvalidRequestUri, orServerError } from "../endpoint/OAuthError.ts"
import { Parameters } from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { extensionEntry } from "../authorization/RequestExtensions.ts"
import { RequestProofs, proveWith } from "../authorization/RequestProofs.ts"
import {
  PUSHED,
  RequestResolution,
  resolveWith,
  type ResolutionStep,
} from "../authorization/RequestResolution.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import { presentedBy } from "../token/TokenEndpoint.ts"
import { Context, DateTime, Duration, Effect, Option, Schema } from "effect"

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

export class PushedRequests extends Context.Service<PushedRequests, Feature>()(
  "@effect-oidc/provider/pushed-requests/PushedRequests",
) {
  static readonly layer = ({ required = false }: Options = {}) =>
    Features.layer(
      PushedRequests,
      Effect.gen(function* () {
        const { issuer, lifetimes } = yield* ProviderConfig
        const authentication = yield* ClientAuthentication
        const authorization = yield* AuthorizationEndpoint
        const proofs = yield* Features.view(RequestProofs)
        const resolution = yield* Features.view(RequestResolution)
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

          return Endpoint.answer(
            Endpoint.Reply.cases.Created.make({
              body: { request_uri: `${PUSHED}${secret}`, expires_in: Duration.toSeconds(LIFETIME) },
            }),
          )
        }, orServerError)

        return [
          RequestResolution.entry(NAME, step),
          extensionEntry({
            name: NAME,
            asksEveryTime: false,
            describe: () => [],
            read: ({ parameters }) => Effect.succeed(Option.fromUndefinedOr(parameters[REFERENCE])),
          }),
          AuthorizationCompletions.entry(
            NAME,
            Effect.fn("PushedRequests.complete")(function* ({ request }) {
              const reference = decodeReference(request.extensions?.[NAME])
              if (Option.isNone(reference)) return

              const isFirst = yield* table.remove(reference.value)
              if (!isFirst) return yield* usedUri
            }, orServerError),
          ),
          ...Endpoint.features(
            {
              name: "pushed_authorization_request",
              path: PATH,
              methods: ["POST"],
              crossOrigin: true,
              handle: (call) =>
                Effect.catch(push(call), (error) =>
                  Effect.succeed(Endpoint.failed("Basic")(error)),
                ),
            },
            Effect.succeed({
              pushed_authorization_request_endpoint: url,
              require_pushed_authorization_requests: required,
            }),
          ),
        ]
      }),
    )
}
