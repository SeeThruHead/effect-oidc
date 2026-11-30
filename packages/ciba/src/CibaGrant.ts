import { allowsGrant, type Client } from "@effect-oidc/core/Client"
import { ClientAuthentication } from "@effect-oidc/core/ClientAuthentication"
import { isBoundAsAsked } from "@effect-oidc/core/ClientDemands"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { IdTokens } from "@effect-oidc/core/IdTokens"
import type { Scope } from "@effect-oidc/core/Ids"
import {
  InvalidBindingMessage,
  InvalidRequest,
  InvalidScope,
  UnauthorizedClient,
  UnknownUserId,
  orServerError,
} from "@effect-oidc/core/OAuthError"
import * as Parameters from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { RequestExtensions } from "@effect-oidc/core/RequestExtensions"
import { RequestResolution } from "@effect-oidc/core/RequestResolution"
import { Scopes } from "@effect-oidc/core/Scopes"
import { words } from "@effect-oidc/core/SpaceDelimited"
import { GrantTypes, presentedBy, type GrantType } from "@effect-oidc/core/TokenEndpoint"
import * as Polling from "@effect-oidc/grant-device/Polling"
import { INTERVAL_SECONDS } from "@effect-oidc/grant-device/Waiting"
import { Duration, Effect, Layer, Option, Predicate, Schema } from "effect"
import { Jwt, type Jwk } from "effect/jose"
import { Approvers, type Hint } from "./Approvers.ts"
import { AuthReqId, Backchannel, GRANT_TYPE, type Notice } from "./Backchannel.ts"
import { modeOf } from "./Delivery.ts"
import { Pings } from "./Pings.ts"
import { Pushes } from "./Pushes.ts"
import { Requests } from "./Requests.ts"

const PATH = "/backchannel_authentication"

const REQUEST_OBJECT = "request_object"

const MESSAGE = "binding_message"

const LONGEST_SECONDS = 600

const Seconds = Schema.FiniteFromString.check(Schema.isInt(), Schema.isGreaterThan(0))

const decodeStart = Parameters.decode(
  Schema.Struct({
    scope: Schema.String,
    requested_expiry: Schema.optionalKey(Seconds),
    client_notification_token: Schema.optionalKey(
      Schema.String.check(Schema.isPattern(/^[A-Za-z0-9\-._~+/]+=*$/), Schema.isMaxLength(1024)),
    ),
  }),
)

const decodePoll = Parameters.decode(Schema.Struct({ auth_req_id: Schema.String }))

const decodeId = Schema.decodeEffect(AuthReqId)

const isMessage = Schema.is(
  Schema.String.check(Schema.isPattern(/^[\P{C}]+$/u), Schema.isMaxLength(128)),
)

const hintNames = ["login_hint", "id_token_hint", "login_hint_token"]

const isKept = (client: Client, scope: Scope): boolean =>
  scope !== "offline_access" || allowsGrant(client, "refresh_token")

const messageIn = Effect.fnUntraced(function* (parameters: Parameters.Parameters) {
  const message = parameters[MESSAGE]
  if (message === undefined || isMessage(message)) return message

  return yield* new InvalidBindingMessage({ description: "it cannot be shown as it is" })
})

const noticeFor = Effect.fnUntraced(function* (client: Client, token: string | undefined) {
  const mode = modeOf(client)
  if (mode === "poll") return
  if (token === undefined)
    return yield* new InvalidRequest({ description: "client_notification_token is required" })

  const notice: Notice = { mode, token }

  return notice
})

const mayAsk = (client: Client): boolean =>
  client.authentication._tag === "Confidential" && allowsGrant(client, GRANT_TYPE)

const mayBeTold = (client: Client, push: boolean): boolean =>
  modeOf(client) !== "push" || (push && isBoundAsAsked(client, {}))

const unsupported = new InvalidRequest({ description: "such requests are not supported" })

const outsideIt = new InvalidRequest({ description: "a signed request carries everything itself" })

const besideSigned = new Set([
  "request",
  "client_id",
  "client_secret",
  "client_assertion",
  "client_assertion_type",
])

const standsAlone = (given: Parameters.Parameters): boolean =>
  Object.keys(given).every((name) => besideSigned.has(name))

const decodeWhole = Schema.decodeUnknownEffect(
  Schema.Struct({
    iss: Schema.String,
    aud: Schema.Union([Schema.String, Schema.Array(Schema.String)]),
    exp: Schema.Finite,
    iat: Schema.Finite,
    nbf: Schema.Finite,
    jti: Schema.NonEmptyString,
  }),
)

const checkAlone = Effect.fnUntraced(function* (request: string, given: Parameters.Parameters) {
  if (!standsAlone(given)) return yield* outsideIt

  yield* Jwt.decodeUnverified(request).pipe(
    Effect.flatMap(({ claims }) => decodeWhole(claims)),
    Effect.mapError(
      () => new InvalidRequest({ description: "the signed request lacks a claim it must have" }),
    ),
  )
})

export type Options = {
  readonly push?: boolean
  readonly requestAlgorithms?: ReadonlyArray<Jwk.AsymmetricAlgorithm>
}

const signingMetadata = (algorithms: Options["requestAlgorithms"]) =>
  algorithms === undefined
    ? {}
    : { backchannel_authentication_request_signing_alg_values_supported: [...algorithms] }

const endpoints = ({ push = false, requestAlgorithms }: Options) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const approvers = yield* Approvers
      const authentication = yield* ClientAuthentication
      const backchannel = yield* Backchannel
      const extensions = yield* RequestExtensions
      const grantTypes = yield* GrantTypes
      const idTokens = yield* IdTokens
      const known = yield* Scopes
      const redeem = yield* Polling.makeExchange
      const resolution = yield* RequestResolution

      const resolved = Effect.fnUntraced(
        function* (client: Client, given: Parameters.Parameters) {
          const opening = yield* resolution.find(REQUEST_OBJECT)
          const { request, request_uri } = given
          if (request_uri !== undefined) return yield* unsupported
          if (request !== undefined) yield* checkAlone(request, given)
          if (Option.isSome(opening)) return yield* opening.value(client, given, given)
          if (request !== undefined) return yield* unsupported

          return given
        },
        Effect.catchTag(
          "InvalidRequestObject",
          ({ description }) => new InvalidRequest({ description }),
        ),
      )

      const scopesFor = Effect.fnUntraced(function* (client: Client, asked: string) {
        const names = words(asked)
        const scopeNames = yield* known.names
        const scopes = client.scopes
          .filter((scope) => names.includes(scope) && scopeNames.includes(scope))
          .filter((scope) => isKept(client, scope))
        if (!scopes.some((scope) => scope === "openid"))
          return yield* new InvalidScope({ description: "the openid scope is required" })

        return scopes
      })

      const subjectIn = Effect.fnUntraced(function* (client: Client, token: string) {
        const verified = yield* idTokens.verifyHint(token)
        if (verified.client !== client.id)
          return yield* new InvalidRequest({ description: "the ID token is another client's" })

        const hint: Hint = { _tag: "Subject", subject: verified.subject }

        return hint
      })

      const hintIn = Effect.fnUntraced(function* (
        client: Client,
        parameters: Parameters.Parameters,
      ) {
        const given = hintNames.filter((name) => parameters[name] !== undefined)
        if (given.length !== 1)
          return yield* new InvalidRequest({ description: "one hint is required" })

        const { id_token_hint, login_hint } = parameters
        if (id_token_hint !== undefined) return yield* subjectIn(client, id_token_hint)
        if (login_hint === undefined)
          return yield* new InvalidRequest({ description: "login_hint_token is not supported" })

        const hint: Hint = { _tag: "Login", text: login_hint }

        return hint
      })

      const personFor = Effect.fnUntraced(function* (
        client: Client,
        parameters: Parameters.Parameters,
      ) {
        const hint = yield* hintIn(client, parameters)
        const found = yield* approvers.find(hint, client)
        if (Option.isNone(found))
          return yield* new UnknownUserId({ description: "nobody here is meant by the hint" })

        return found.value
      })

      const begin = Effect.fn("CibaGrant.begin")(function* (call: Endpoint.Call) {
        const presented = yield* presentedBy(call)
        const client = yield* authentication.authenticate(presented)
        if (!mayAsk(client) || !mayBeTold(client, push))
          return yield* new UnauthorizedClient({ description: "the client may not ask this way" })

        const parameters = yield* resolved(client, presented.parameters)
        const request = yield* decodeStart(parameters)
        const scopes = yield* scopesFor(client, request.scope)
        const message = yield* messageIn(parameters)
        const notice = yield* noticeFor(client, request.client_notification_token)
        const read = yield* extensions.read({ client, parameters, scopes })
        const account = yield* personFor(client, parameters)
        const seconds = Math.min(request.requested_expiry ?? LONGEST_SECONDS, LONGEST_SECONDS)
        const id = yield* backchannel.start(client, {
          account,
          scopes,
          extensions: { ...read, ...(message === undefined ? {} : { [MESSAGE]: message }) },
          message,
          notice,
          lifetime: Duration.seconds(seconds),
        })

        return Endpoint.document({
          auth_req_id: id,
          expires_in: seconds,
          interval: INTERVAL_SECONDS,
        })
      }, orServerError)

      const exchange: GrantType = Effect.fn("CibaGrant.exchange")(function* ({
        client,
        parameters,
        presented,
      }) {
        if (modeOf(client) === "push")
          return yield* new UnauthorizedClient({ description: "the client's tokens are pushed" })

        const { auth_req_id } = yield* decodePoll(parameters)
        const id = yield* Effect.mapError(decodeId(auth_req_id), () => Polling.invalidGrant)
        const seen = yield* backchannel.approved(id, client.id)
        const poll = backchannel.poll(id, client.id, seen).pipe(orServerError)

        return yield* redeem({ client, presented, seen, poll })
      }, orServerError)

      yield* grantTypes.add(GRANT_TYPE, exchange)
      yield* extensions.add({
        name: MESSAGE,
        asksEveryTime: true,
        describe: (value) => (Predicate.isString(value) ? [`Message: ${value}`] : []),
        read: () => Effect.succeedNone,
      })
      yield* Endpoint.install(
        {
          name: "backchannel_authentication",
          path: PATH,
          methods: ["POST"],
          handle: (call) =>
            Effect.catch(begin(call), (error) => Effect.succeed(Endpoint.failed("Basic")(error))),
        },
        Effect.succeed({
          backchannel_authentication_endpoint: `${issuer}${PATH}`,
          backchannel_token_delivery_modes_supported: ["poll", "ping", ...(push ? ["push"] : [])],
          backchannel_user_code_parameter_supported: false,
          ...signingMetadata(requestAlgorithms),
        }),
      )
    }),
  )

export const layer = (options: Options = {}) =>
  Layer.mergeAll(endpoints(options), Pings.layerWorker, Pushes.layerWorker).pipe(
    Layer.provideMerge(Backchannel.layer),
    Layer.provide(Pings.layer),
    Layer.provide(Pushes.layer),
    Layer.provide(Requests.layer),
  )
