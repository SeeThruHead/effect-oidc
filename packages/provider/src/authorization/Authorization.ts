import { Array, Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import type { AuthorizationRequest, Prompt } from "./AuthorizationRequest.ts"
import type { Client } from "../client/Client.ts"
import { Consents } from "../interaction/Consents.ts"
import { Continuations } from "./Continuations.ts"
import { answer, Reply, type Answer } from "../endpoint/Endpoint.ts"
import { worksOffline, type CodeBinding, type Grant } from "../grant/Grant.ts"
import { Grants } from "../grant/Grants.ts"
import { BrowserToken, InteractionId } from "../identifier/Ids.ts"
import { Interaction, LATE, Question, type Performed } from "../interaction/Interaction.ts"
import {
  AccessDenied,
  ConsentRequired,
  LoginRequired,
  codeOf,
  orServerError,
  type InvalidRequestUri,
  type OAuthError,
  type ServerError,
} from "../endpoint/OAuthError.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import * as Feature from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import { RequestExtensions } from "./RequestExtensions.ts"
import { ResponseModes, sendingMode, type Fields, type Target } from "./ResponseMode.ts"
import { ResponseTypes } from "./ResponseType.ts"
import * as Rule from "../rule/Rule.ts"
import { Secrets } from "../storage/Secrets.ts"
import type { Session } from "../session/Sessions.ts"
import * as SignInPolicy from "./internal/SignInPolicy.ts"
import { Subjects } from "../account/Subjects.ts"
import * as Table from "../storage/Table.ts"

export type Attempt = {
  readonly client: Client
  readonly request: AuthorizationRequest
  readonly performed: Performed
  readonly browser: BrowserToken
  readonly session: Option.Option<Session>
}

export type AuthorizationField = (granted: {
  readonly client: Client
  readonly request: AuthorizationRequest
  readonly session: Session
}) => Effect.Effect<Fields>

export type AuthorizationCheck = (attempted: {
  readonly client: Client
  readonly request: AuthorizationRequest
  readonly session: Session
}) => Effect.Effect<void, AccessDenied | ServerError>

export const AuthorizationChecks = Feature.slot<AuthorizationCheck>("AuthorizationChecks")

export type AuthorizationDemand = (attempted: {
  readonly client: Client
  readonly request: AuthorizationRequest
  readonly session: Session
}) => boolean

export const AuthorizationDemands = Feature.slot<AuthorizationDemand>("AuthorizationDemands")

export type AuthorizationCompletion = (completed: {
  readonly client: Client
  readonly request: AuthorizationRequest
  readonly session: Session
}) => Effect.Effect<void, AccessDenied | InvalidRequestUri | ServerError>

export const AuthorizationCompletions = Feature.slot<AuthorizationCompletion>(
  "AuthorizationCompletions",
)

const tooWeak = new AccessDenied({ description: "this app asks for a stronger sign-in" })

export const AuthorizationFields = Feature.slot<AuthorizationField>("AuthorizationFields")

const merged = (all: Fields, each: Fields): Fields => ({ ...all, ...each })

const decodeDefaultAge = Schema.decodeUnknownOption(Schema.Struct({ default_max_age: Schema.Int }))

const strictestAge = (client: Client, asked: number | undefined): number => {
  const own = Option.map(decodeDefaultAge(client.metadata), (known) => known.default_max_age)

  return Math.min(
    asked ?? Infinity,
    Option.getOrElse(own, () => Infinity),
  )
}

const isTooOld = (session: Session, maxAge: number, now: DateTime.Utc): boolean =>
  Duration.toSeconds(DateTime.distance(session.signIn.at, now)) > maxAge

const covers = (granted: ReadonlyArray<string>, asked: ReadonlyArray<string>): boolean =>
  Array.difference(asked, granted).length === 0

export class Authorization extends Context.Service<
  Authorization,
  {
    readonly advance: (attempt: Attempt) => Effect.Effect<Answer>
    readonly deny: (target: Target, error: OAuthError) => Effect.Effect<Answer>
  }
>()("@effect-oidc/provider/authorization/Authorization") {
  static readonly layer = Layer.effect(
    Authorization,
    Effect.gen(function* () {
      const { issuer, lifetimes, sharedSession } = yield* ProviderConfig
      const modes = yield* Features.view(ResponseModes)
      const types = yield* Features.view(ResponseTypes)
      const extraFields = yield* Features.view(AuthorizationFields)
      const checks = yield* Features.view(AuthorizationChecks)
      const completions = yield* Features.view(AuthorizationCompletions)
      const demands = yield* Features.view(AuthorizationDemands)
      const requestExtensions = yield* RequestExtensions
      const continuations = yield* Features.view(Continuations)
      const grants = yield* Grants
      const consents = yield* Consents
      const subjects = yield* Subjects
      const secrets = yield* Secrets
      const interactions = yield* Table.makeSecret("interactions", Interaction)

      const respond = Effect.fnUntraced(function* (target: Target, fields: Fields) {
        const mode = yield* sendingMode(modes, target.mode).pipe(
          Effect.flatMap(Effect.fromOption),
          Effect.orDie,
        )
        const reply = yield* mode.send(target, {
          ...fields,
          ...(target.state === undefined ? {} : { state: target.state }),
          iss: issuer,
        })

        return answer(reply)
      })

      const continuationOf = (name: string) =>
        continuations.find(name).pipe(Effect.flatMap(Effect.fromOption), Effect.orDie)

      const deny = Effect.fn("Authorization.deny")(function* (target: Target, error: OAuthError) {
        if (target.continuation === undefined)
          return yield* respond(target, {
            error: codeOf(error),
            error_description: error.description,
          })

        const { key, name } = target.continuation
        const continuation = yield* continuationOf(name)
        const reply = yield* continuation.refused(key, error)

        return answer(reply)
      })

      const ask = Effect.fnUntraced(function* (attempt: Attempt, question: Question) {
        const id = yield* secrets.mint((text) => InteractionId.make(text))
        const now = yield* DateTime.now
        const browser = yield* secrets.hash(attempt.browser)
        const expiresAt = DateTime.addDuration(now, lifetimes.interaction)

        yield* interactions.insert(
          id,
          {
            browser,
            request: attempt.request,
            performed: attempt.performed,
            question,
            expiresAt,
          },
          { expiresAt: DateTime.addDuration(expiresAt, LATE) },
        )

        return answer(Reply.cases.Interact.make({ interaction: id }))
      })

      const resume = Effect.fnUntraced(function* (
        { key, name }: NonNullable<Target["continuation"]>,
        grant: Grant,
      ) {
        const continuation = yield* continuationOf(name)
        const reply = yield* continuation.granted(key, grant)

        return answer(reply)
      })

      const issue = Effect.fnUntraced(function* (attempt: Attempt, session: Session) {
        const { client, request } = attempt
        const all = yield* completions.all
        yield* Effect.forEach(all, (complete) => complete({ client, request, session }), {
          discard: true,
        })
        const { challenge, claims, extensions, nonce } = request
        const binding: CodeBinding = {
          redirectUri: request.target.redirectUri,
          ...(challenge === undefined ? {} : { challenge }),
        }
        const grant = yield* grants.open({
          client: client.id,
          signIn: session.signIn,
          session: session.id,
          ...(worksOffline(request.scopes) ? {} : { until: session.expiresAt }),
          scopes: request.scopes,
          binding,
          ...(nonce === undefined ? {} : { nonce }),
          ...(claims === undefined ? {} : { claims }),
          ...(extensions === undefined ? {} : { extensions }),
        })

        const contributions = yield* extraFields.all
        const extra = yield* Effect.forEach(contributions, (field) =>
          field({ client, request, session }),
        )
        if (request.target.continuation !== undefined)
          return yield* resume(request.target.continuation, grant)

        const type = yield* types
          .find(request.responseType)
          .pipe(Effect.flatMap(Effect.fromOption), Effect.orDie)
        const issued = yield* type.respond({ client, grant, request })

        return yield* respond(request.target, Array.reduce(extra, issued, merged))
      })

      const usableSession = ({ performed, session }: Attempt): Option.Option<Session> =>
        sharedSession || performed.login ? session : Option.none()

      const consentCovers = Effect.fnUntraced(function* (
        { client, performed, request }: Attempt,
        session: Session,
      ) {
        if (performed.consent || client.consent === "Implicit") return true

        const isAsked = yield* requestExtensions.asksEveryTime(request.extensions)
        if (isAsked) return false

        const granted = yield* consents.granted({
          account: session.signIn.account,
          client: client.id,
        })

        return covers(granted, request.scopes)
      })

      const isStrongEnough = ({ client, request }: Attempt, session: Session) =>
        Effect.map(demands.all, (all) =>
          all.every((demand) => demand({ client, request, session })),
        )

      const isOutdated = Effect.fnUntraced(function* (attempt: Attempt, session: Session) {
        const now = yield* DateTime.now
        const isStrong = yield* isStrongEnough(attempt, session)
        const maxAge = strictestAge(attempt.client, attempt.request.maxAge)

        return !isStrong || isTooOld(session, maxAge, now)
      })

      const factsAbout = Effect.fnUntraced(function* (
        attempt: Attempt,
        session: Option.Option<Session>,
      ) {
        const { client, performed, request } = attempt
        const asked = (prompt: Prompt): boolean => request.prompts.includes(prompt)
        const subject = yield* Effect.transposeOption(
          Option.map(session, ({ signIn }) => subjects.of(client, signIn.account)),
        )
        const consented = yield* Effect.transposeOption(
          Option.map(session, (current) => consentCovers(attempt, current)),
        )
        const hinted = Option.fromUndefinedOr(request.subject)
        const outdated = yield* Effect.transposeOption(
          Option.map(session, (current) => isOutdated(attempt, current)),
        )
        const facts: SignInPolicy.SignInFacts = {
          signedIn: Option.isSome(session),
          tooOld: Option.getOrElse(outdated, () => false),
          otherSubject: Option.exists(
            Option.all([hinted, subject]),
            ([wanted, actual]) => wanted !== actual,
          ),
          promptNone: asked("none"),
          promptLogin: asked("login"),
          promptSelect: asked("select_account"),
          promptConsent: asked("consent"),
          loginDone: performed.login,
          selectDone: performed.select,
          consentDone: performed.consent,
          consentCovers: Option.getOrElse(consented, () => false),
        }

        return facts
      })

      const checkAccess = Effect.fnUntraced(function* (attempt: Attempt, session: Session) {
        const { client, request } = attempt
        const all = yield* checks.all
        const isStrong = yield* isStrongEnough(attempt, session)
        if (!isStrong) return yield* tooWeak

        yield* Effect.forEach(all, (check) => check({ client, request, session }), {
          discard: true,
        })
      })

      const proceed = Effect.fnUntraced(function* (attempt: Attempt) {
        const session = usableSession(attempt)
        const facts = yield* factsAbout(attempt, session)
        const { outcome } = Rule.decide(SignInPolicy.signIn, facts)
        if (outcome === "LoginRequired")
          return yield* new LoginRequired({ description: "the user must sign in" })
        if (outcome === "ConsentRequired")
          return yield* new ConsentRequired({ description: "the user must consent" })
        if (Option.isNone(session)) return yield* ask(attempt, Question.cases.Login.make({}))

        const { account } = session.value.signIn
        if (outcome === "AskLogin")
          return yield* ask(attempt, Question.cases.Login.make({ current: account }))
        if (outcome === "AskAccount")
          return yield* ask(attempt, Question.cases.Account.make({ current: account }))
        yield* checkAccess(attempt, session.value)
        if (outcome === "AskConsent")
          return yield* ask(attempt, Question.cases.Consent.make({ account }))

        return yield* issue(attempt, session.value)
      })

      const advance = Effect.fn("Authorization.advance")(function* (attempt: Attempt) {
        return yield* orServerError(proceed(attempt)).pipe(
          Effect.catch((error) => deny(attempt.request.target, error)),
        )
      })

      return Authorization.of({ advance, deny })
    }),
  )
}
