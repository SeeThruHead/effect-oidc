import { Context, Effect, Layer, Option, Result, Schema } from "effect"
import { Authorization } from "./Authorization.ts"
import * as AuthorizationRequest from "./AuthorizationRequest.ts"
import { acceptsRedirect, type Client } from "./Client.ts"
import { ClientRegistry } from "./ClientRegistry.ts"
import * as Endpoint from "./Endpoint.ts"
import { IdTokens } from "./IdTokens.ts"
import { BrowserToken, ClientId } from "./Ids.ts"
import { nothingPerformed } from "./Interaction.ts"
import { InvalidRequest, orServerError, type OAuthError } from "./OAuthError.ts"
import * as Parameters from "./Parameters.ts"
import { ProviderConfig } from "./ProviderConfig.ts"
import { RequestResolution, resolveWith } from "./RequestResolution.ts"
import { ResponseModes, defaultMode, type Target } from "./ResponseMode.ts"
import { ResponseTypes, normalized } from "./ResponseType.ts"
import { Secrets } from "./Secrets.ts"
import { Sessions } from "./Sessions.ts"

const PATH = "/authorize"

const decodeClientId = Schema.decodeUnknownOption(ClientId)

export class AuthorizationEndpoint extends Context.Service<
  AuthorizationEndpoint,
  {
    readonly authorize: (call: Endpoint.Call) => Effect.Effect<Endpoint.Answer>
    readonly validate: (
      client: Client,
      parameters: Parameters.Parameters,
    ) => Effect.Effect<void, OAuthError>
  }
>()("@effect-oidc/core/AuthorizationEndpoint") {
  static readonly layer = Layer.effect(
    AuthorizationEndpoint,
    Effect.gen(function* () {
      const config = yield* ProviderConfig
      const clients = yield* ClientRegistry
      const modes = yield* ResponseModes
      const types = yield* ResponseTypes
      const resolution = yield* RequestResolution
      const sessions = yield* Sessions
      const secrets = yield* Secrets
      const idTokens = yield* IdTokens
      const authorization = yield* Authorization

      const clientOf = Effect.fnUntraced(function* (parameters: Parameters.Parameters) {
        const id = decodeClientId(parameters["client_id"])
        const client = yield* Effect.transposeOption(Option.map(id, (known) => clients.find(known)))
        const found = Option.flatten(client)
        if (Option.isNone(found))
          return yield* new InvalidRequest({ description: "client_id is missing or unknown" })

        return found.value
      })

      const modeOf = Effect.fnUntraced(function* (parameters: Parameters.Parameters) {
        const type = yield* types.find(normalized(parameters["response_type"] ?? ""))
        const usual = Option.match(type, {
          onNone: () => defaultMode,
          onSome: (found) => found.defaultMode,
        })
        const name = parameters["response_mode"] ?? usual
        const known = yield* modes.find(name)

        return Option.isSome(known) ? name : usual
      })

      const targetOf = Effect.fnUntraced(function* (
        client: Client,
        parameters: Parameters.Parameters,
      ) {
        const redirectUri = yield* AuthorizationRequest.redirectUriOf(client, parameters, (uri) =>
          acceptsRedirect(client, uri),
        )
        const state = parameters["state"]
        const target: Target = {
          redirectUri,
          mode: yield* modeOf(parameters),
          ...(state === undefined ? {} : { state }),
        }

        return target
      })

      const identify = Effect.fnUntraced(function* (call: Endpoint.Call) {
        const given = yield* Parameters.fromPairs(call.parameters)
        const client = yield* clientOf(given)
        const steps = yield* resolution.all
        const resolved = yield* Effect.result(resolveWith(steps, client, given))
        const parameters = Result.getOrElse(resolved, () => given)
        const target = yield* targetOf(client, parameters)

        return { client, parameters, target, problem: Result.getFailure(resolved) }
      })

      const checkMode = Effect.fnUntraced(function* (
        parameters: Parameters.Parameters,
        target: Target,
      ) {
        const asked = parameters["response_mode"]
        if (asked === undefined || asked === target.mode) return

        return yield* new InvalidRequest({ description: "response_mode is not supported" })
      })

      const requestFor = Effect.fnUntraced(function* (identified: {
        readonly client: Client
        readonly parameters: Parameters.Parameters
        readonly target: Target
        readonly problem: Option.Option<OAuthError>
      }) {
        if (Option.isSome(identified.problem)) return yield* identified.problem.value
        yield* checkMode(identified.parameters, identified.target)

        return yield* AuthorizationRequest.parse({
          ...identified,
          scopes: config.scopeNames,
          types,
          subjectOf: (hint) => Effect.map(idTokens.verifyHint(hint), ({ subject }) => subject),
        })
      })

      const validate = Effect.fn("AuthorizationEndpoint.validate")(function* (
        client: Client,
        parameters: Parameters.Parameters,
      ) {
        const target = yield* targetOf(client, parameters)
        yield* requestFor({ client, parameters, target, problem: Option.none() })
      })

      const browserOf = (call: Endpoint.Call) =>
        call.browser === undefined
          ? secrets.mint((token) => BrowserToken.make(token))
          : Effect.succeed(call.browser)

      const sessionOf = Effect.fnUntraced(function* (call: Endpoint.Call) {
        const found = yield* Effect.transposeOption(
          Option.map(Option.fromUndefinedOr(call.session), (token) => sessions.find(token)),
        )

        return Option.flatten(found)
      })

      const authorize = Effect.fn("AuthorizationEndpoint.authorize")(
        function* (call: Endpoint.Call) {
          const identified = yield* identify(call)
          const { client, target } = identified

          return yield* Effect.gen(function* () {
            const request = yield* requestFor(identified)
            const browser = yield* browserOf(call)
            const session = yield* sessionOf(call)
            const answered = yield* authorization.advance({
              client,
              request,
              performed: nothingPerformed,
              browser,
              session,
            })

            return { ...answered, browser }
          }).pipe(
            orServerError,
            Effect.catch((error) => authorization.deny(target, error)),
          )
        },
        orServerError,
        Effect.catch((error) => Effect.succeed(Endpoint.refused(error))),
      )

      yield* Endpoint.install(
        { name: "authorization", path: PATH, methods: ["GET", "POST"], handle: authorize },
        Effect.map(types.names, (names) => ({
          authorization_endpoint: `${config.issuer}${PATH}`,
          response_types_supported: [...names],
          code_challenge_methods_supported: ["S256"],
        })),
      )

      return AuthorizationEndpoint.of({ authorize, validate })
    }),
  )
}
