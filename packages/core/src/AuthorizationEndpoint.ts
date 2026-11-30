import { Context, Effect, Layer, Option, Schema } from "effect"
import { Authorization } from "./Authorization.ts"
import * as AuthorizationRequest from "./AuthorizationRequest.ts"
import { acceptsRedirect, type Client } from "./Client.ts"
import { ClientRegistry } from "./ClientRegistry.ts"
import * as Endpoint from "./Endpoint.ts"
import { IdTokens } from "./IdTokens.ts"
import { BrowserToken, ClientId } from "./Ids.ts"
import { nothingPerformed } from "./Interaction.ts"
import { InvalidRequest, orServerError } from "./OAuthError.ts"
import * as Parameters from "./Parameters.ts"
import { ProviderConfig } from "./ProviderConfig.ts"
import { ResponseModes, defaultMode, type Target } from "./ResponseMode.ts"
import { Secrets } from "./Secrets.ts"
import { Sessions } from "./Sessions.ts"

const PATH = "/authorize"

const decodeClientId = Schema.decodeUnknownOption(ClientId)

export class AuthorizationEndpoint extends Context.Service<
  AuthorizationEndpoint,
  {
    readonly authorize: (call: Endpoint.Call) => Effect.Effect<Endpoint.Answer>
  }
>()("@effect-oidc/core/AuthorizationEndpoint") {
  static readonly layer = Layer.effect(
    AuthorizationEndpoint,
    Effect.gen(function* () {
      const config = yield* ProviderConfig
      const clients = yield* ClientRegistry
      const modes = yield* ResponseModes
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
        const name = parameters["response_mode"] ?? defaultMode
        const known = yield* modes.find(name)

        return Option.isSome(known) ? name : defaultMode
      })

      const identify = Effect.fnUntraced(function* (call: Endpoint.Call) {
        const parameters = yield* Parameters.fromPairs(call.parameters)
        const client = yield* clientOf(parameters)
        const redirectUri = yield* AuthorizationRequest.redirectUriOf(client, parameters, (uri) =>
          acceptsRedirect(client, uri),
        )
        const state = parameters["state"]
        const target: Target = {
          redirectUri,
          mode: yield* modeOf(parameters),
          ...(state === undefined ? {} : { state }),
        }

        return { client, parameters, target }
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
      }) {
        yield* checkMode(identified.parameters, identified.target)

        return yield* AuthorizationRequest.parse({
          ...identified,
          scopes: config.scopeNames,
          subjectOf: (hint) => Effect.map(idTokens.verifyHint(hint), ({ subject }) => subject),
        })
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
        Effect.succeed({
          authorization_endpoint: `${config.issuer}${PATH}`,
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        }),
      )

      return AuthorizationEndpoint.of({ authorize })
    }),
  )
}
