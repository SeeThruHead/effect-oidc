import { Array, Context, Effect, Layer, Option, Record, Result, Schema } from "effect"
import * as Features from "../feature/Features.ts"
import { Authorization } from "./Authorization.ts"
import * as AuthorizationRequest from "./AuthorizationRequest.ts"
import { acceptsRedirect, type Client } from "../client/Client.ts"
import { hasSteps } from "../internal/ClientDemands.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { IdTokens } from "../token/IdTokens.ts"
import { SignInHolders, type Found, type Taken, type Wanted } from "../interaction/SignInHolders.ts"
import { BrowserToken, ClientId, type SessionToken } from "../identifier/Ids.ts"
import { nothingPerformed } from "../interaction/Interaction.ts"
import {
  InvalidRequest,
  LoginRequired,
  ServerError,
  orServerError,
  type OAuthError,
} from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { RequestExtensions } from "./RequestExtensions.ts"
import { RequestResolution, resolveWith } from "./RequestResolution.ts"
import {
  ResponseModes,
  defaultMode,
  resolveMode,
  sendingMode,
  type Target,
} from "./ResponseMode.ts"
import { ResponseTypes, normalized } from "./ResponseType.ts"
import { Scopes } from "../account/Scopes.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Sessions, type Session } from "../session/Sessions.ts"

const PATH = "/authorize"

const unprotected = new ServerError({
  description: "the client wants its requests protected in a way this provider cannot",
})

type Started = { readonly session: Session; readonly token: SessionToken }

const startOf = ({ session, token }: Started): Endpoint.SessionChange => ({
  _tag: "Start",
  session: token,
  id: session.id,
})

const isTaken = (found: Found): found is Taken => found._tag === "Taken"

const isContested = (found: Found): boolean => found._tag === "Contested"

const contested = new LoginRequired({ description: "another sign-in is waiting to go on" })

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
>()("@effect-oidc/provider/authorization/AuthorizationEndpoint") {
  static readonly layer = Layer.effect(
    AuthorizationEndpoint,
    Effect.gen(function* () {
      const config = yield* ProviderConfig
      const clients = yield* ClientRegistry
      const modes = yield* Features.view(ResponseModes)
      const types = yield* Features.view(ResponseTypes)
      const resolution = yield* Features.view(RequestResolution)
      const extensions = yield* RequestExtensions
      const scopes = yield* Scopes
      const sessions = yield* Sessions
      const secrets = yield* Secrets
      const idTokens = yield* IdTokens
      const authorization = yield* Authorization
      const holders = yield* Features.view(SignInHolders)

      const clientOf = Effect.fnUntraced(function* (parameters: Parameters.Parameters) {
        const id = decodeClientId(parameters["client_id"])
        const client = yield* Effect.transposeOption(Option.map(id, (known) => clients.find(known)))
        const found = Option.flatten(client)
        if (Option.isNone(found))
          return yield* new InvalidRequest({ description: "client_id is missing or unknown" })

        return found.value
      })

      const typeOf = (parameters: Parameters.Parameters) =>
        types.find(normalized(parameters["response_type"] ?? ""))

      const usualMode = (parameters: Parameters.Parameters) =>
        Effect.map(
          typeOf(parameters),
          Option.match({ onNone: () => defaultMode, onSome: (type) => type.defaultMode }),
        )

      const askedMode = Effect.fnUntraced(function* (parameters: Parameters.Parameters) {
        const usual = yield* usualMode(parameters)

        return yield* resolveMode(modes, parameters["response_mode"] ?? usual, usual)
      })

      const modeOf = Effect.fnUntraced(function* (parameters: Parameters.Parameters) {
        const usual = yield* usualMode(parameters)
        const asked = yield* askedMode(parameters)

        return Option.getOrElse(asked, () => usual)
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
          client: client.id,
          redirectUri,
          mode: yield* modeOf(parameters),
          ...(state === undefined ? {} : { state }),
        }

        return target
      })

      const identify = Effect.fnUntraced(function* (call: Endpoint.Call) {
        const given = yield* Parameters.fromPairs(call.parameters)
        const client = yield* clientOf(given)
        const installed = yield* resolution.names
        if (!hasSteps(client, installed)) return yield* unprotected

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
        const asked = yield* askedMode(parameters)
        if (Option.isNone(asked))
          return yield* new InvalidRequest({ description: "response_mode is not supported" })

        const type = yield* typeOf(parameters)
        const mode = yield* sendingMode(modes, target.mode)
        const carriesTokens = Option.exists(type, (found) => found.carriesTokens)
        if (carriesTokens && Option.exists(mode, ({ carrier }) => carrier === "query"))
          return yield* new InvalidRequest({ description: "tokens are never sent in a query" })
      })

      const requestFor = Effect.fnUntraced(function* (identified: {
        readonly client: Client
        readonly parameters: Parameters.Parameters
        readonly target: Target
        readonly problem: Option.Option<OAuthError>
      }) {
        if (Option.isSome(identified.problem)) return yield* identified.problem.value
        yield* checkMode(identified.parameters, identified.target)

        const request = yield* AuthorizationRequest.parse({
          ...identified,
          scopes: yield* scopes.names,
          types,
          subjectOf: (hint) => Effect.map(idTokens.verifyHint(hint), ({ subject }) => subject),
        })
        const { client, parameters } = identified
        const read = yield* extensions.read({ client, parameters, scopes: request.scopes })
        if (Record.isEmptyRecord(read)) return request

        return { ...request, extensions: read }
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

      const startedFrom = Effect.fnUntraced(function* ({ confirm, isItsOwn, signIn }: Taken) {
        const { session, token } = yield* sessions.start(signIn)
        const isConfirmed = yield* confirm(session)
        if (!isConfirmed) yield* sessions.end(session)
        const found = yield* sessions.find(token)

        return Option.map(found, (live) => ({ isItsOwn, session: live, token }))
      })

      const heldFor = Effect.fnUntraced(function* (wanted: Wanted) {
        const all = yield* holders.all
        const found = yield* Effect.forEach(all, (holder) => holder.take(wanted))
        if (found.some(isContested)) return yield* contested

        const started = yield* Effect.transposeOption(
          Option.map(Array.findFirst(found, isTaken), startedFrom),
        )

        return Option.flatten(started)
      })

      const advanced = Effect.fnUntraced(function* (wanted: Wanted) {
        const { browser, client, request, session } = wanted
        const held = yield* heldFor(wanted)
        const performed = {
          ...nothingPerformed,
          login: Option.exists(held, (each) => each.isItsOwn),
        }
        if (Option.isNone(held))
          return yield* authorization.advance({ client, request, performed, browser, session })

        yield* Effect.transposeOption(Option.map(session, sessions.end))
        const answered = yield* authorization.advance({
          client,
          request,
          performed,
          browser,
          session: Option.some(held.value.session),
        })

        return { ...answered, session: startOf(held.value) }
      })

      const authorize = Effect.fn("AuthorizationEndpoint.authorize")(
        function* (call: Endpoint.Call) {
          const identified = yield* identify(call)
          const { client, target } = identified

          return yield* Effect.gen(function* () {
            const request = yield* requestFor(identified)
            const browser = yield* browserOf(call)
            const session = yield* sessionOf(call)
            const answered = yield* advanced({ client, browser, request, session })

            return { ...answered, browser }
          }).pipe(
            orServerError,
            Effect.catch((error) => authorization.deny(target, error)),
          )
        },
        orServerError,
        Effect.catch((error) => Effect.succeed(Endpoint.refused(error))),
      )

      yield* Features.add(
        Endpoint.features(
          { name: "authorization", path: PATH, methods: ["GET", "POST"], handle: authorize },
          Effect.map(types.names, (names) => ({
            authorization_endpoint: `${config.issuer}${PATH}`,
            response_types_supported: [...names],
            code_challenge_methods_supported: ["S256"],
          })),
        ),
      )

      return AuthorizationEndpoint.of({ authorize, validate })
    }),
  )
}
