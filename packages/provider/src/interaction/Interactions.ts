import { Array, Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { Authorization } from "../authorization/Authorization.ts"
import type { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import type { Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { Consents } from "./Consents.ts"
import type { Answer } from "../endpoint/Endpoint.ts"
import type { SignIn } from "../grant/Grant.ts"
import {
  Scope,
  type BrowserToken,
  type InteractionId,
  type SessionToken,
} from "../identifier/Ids.ts"
import { Interaction, type Performed, type Question } from "./Interaction.ts"
import { AccessDenied } from "../endpoint/OAuthError.ts"
import { RequestExtensions } from "../authorization/RequestExtensions.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Sessions, type Session } from "../session/Sessions.ts"
import * as Table from "../storage/Table.ts"

export class InteractionGone extends Schema.TaggedError<
  InteractionGone,
  { readonly brand: unique symbol }
>()("InteractionGone", {}) {
  override get message() {
    return "this sign-in is no longer open; start again from the app"
  }
}

export class InteractionsUnavailable extends Schema.TaggedError<
  InteractionsUnavailable,
  { readonly brand: unique symbol }
>()("InteractionsUnavailable", { cause: Schema.Defect() }) {}

export type InteractionError = InteractionGone | InteractionsUnavailable

export type Visit = {
  readonly interaction: InteractionId
  readonly browser: Option.Option<BrowserToken>
  readonly session: Option.Option<SessionToken>
}

export type Shown = {
  readonly client: Client
  readonly request: AuthorizationRequest
  readonly question: Question
  readonly details: ReadonlyArray<string>
}

type Opened = Omit<Shown, "details"> & {
  readonly performed: Performed
  readonly browser: BrowserToken
  readonly session: Option.Option<Session>
}

const gone = new InteractionGone()

const isGone = Schema.is(InteractionGone)

const found = <A, E>(effect: Effect.Effect<Option.Option<A>, E>) =>
  Effect.flatMap(effect, Option.match({ onNone: () => Effect.fail(gone), onSome: Effect.succeed }))

const asInteractionError = Effect.mapError((error: { readonly _tag: string }) =>
  isGone(error) ? error : new InteractionsUnavailable({ cause: error }),
)

const answersAs = (session: Option.Option<Session>, question: Question): boolean => {
  if (question._tag === "Login") return true
  const account = question._tag === "Consent" ? question.account : question.current

  return Option.exists(session, (current) => current.signIn.account === account)
}

export class Interactions extends Context.Service<
  Interactions,
  {
    readonly show: (visit: Visit) => Effect.Effect<Shown, InteractionError>
    readonly signIn: (
      visit: Visit,
      signIn: Omit<SignIn, "at">,
    ) => Effect.Effect<Answer, InteractionError>
    readonly keepAccount: (visit: Visit) => Effect.Effect<Answer, InteractionError>
    readonly consent: (
      visit: Visit,
      accepted: ReadonlyArray<Scope>,
    ) => Effect.Effect<Answer, InteractionError>
    readonly deny: (visit: Visit) => Effect.Effect<Answer, InteractionError>
  }
>()("@effect-oidc/provider/interaction/Interactions") {
  static readonly layer = Layer.effect(
    Interactions,
    Effect.gen(function* () {
      const authorization = yield* Authorization
      const clients = yield* ClientRegistry
      const consents = yield* Consents
      const extensions = yield* RequestExtensions
      const secrets = yield* Secrets
      const sessions = yield* Sessions
      const table = yield* Table.makeSecret("interactions", Interaction)

      const sessionOf = Effect.fnUntraced(function* (token: Option.Option<SessionToken>) {
        const current = yield* Effect.transposeOption(
          Option.map(token, (known) => sessions.find(known)),
        )

        return Option.flatten(current)
      })

      const look = Effect.fnUntraced(function* (visit: Visit) {
        const interaction = yield* found(table.find(visit.interaction))
        const browser = yield* found(Effect.succeed(visit.browser))
        const presented = yield* secrets.hash(browser)
        const now = yield* DateTime.now
        if (interaction.browser !== presented) return yield* gone
        if (!DateTime.isLessThan(now, interaction.expiresAt)) return yield* gone

        const { performed, question, request } = interaction
        const opened: Opened = {
          client: yield* found(clients.find(request.client)),
          request,
          performed,
          question,
          browser,
          session: yield* sessionOf(visit.session),
        }

        return opened
      })

      const take = Effect.fnUntraced(function* (visit: Visit, asked: ReadonlyArray<string>) {
        const opened = yield* look(visit)
        if (!asked.includes(opened.question._tag)) return yield* gone
        if (!answersAs(opened.session, opened.question)) return yield* gone

        const won = yield* table.remove(visit.interaction)
        if (!won) return yield* gone

        return opened
      })

      const show = Effect.fn("Interactions.show")(function* (visit: Visit) {
        const { client, question, request } = yield* look(visit)
        const details = yield* extensions.describe(request.extensions)

        return { client, question, request, details }
      }, asInteractionError)

      const signIn = Effect.fn("Interactions.signIn")(function* (
        visit: Visit,
        details: Omit<SignIn, "at">,
      ) {
        const opened = yield* take(visit, ["Login", "Account"])
        const at = yield* DateTime.now
        const { session, token } = yield* sessions.start({ ...details, at })
        yield* Effect.transposeOption(Option.map(opened.session, (old) => sessions.end(old)))

        const answered = yield* authorization.advance({
          ...opened,
          performed: { ...opened.performed, login: true },
          session: Option.some(session),
        })

        return { ...answered, session: { _tag: "Start" as const, session: token, id: session.id } }
      }, asInteractionError)

      const keepAccount = Effect.fn("Interactions.keepAccount")(function* (visit: Visit) {
        const opened = yield* take(visit, ["Account"])

        return yield* authorization.advance({
          ...opened,
          performed: { ...opened.performed, select: true },
        })
      }, asInteractionError)

      const consent = Effect.fn("Interactions.consent")(function* (
        visit: Visit,
        accepted: ReadonlyArray<Scope>,
      ) {
        const opened = yield* take(visit, ["Consent"])
        const session = yield* found(Effect.succeed(opened.session))
        const scopes = Array.intersection(opened.request.scopes, accepted)
        yield* consents.grant({ account: session.signIn.account, client: opened.client.id }, scopes)

        return yield* authorization.advance({
          ...opened,
          request: { ...opened.request, scopes },
          performed: { ...opened.performed, consent: true },
        })
      }, asInteractionError)

      const deny = Effect.fn("Interactions.deny")(function* (visit: Visit) {
        const { request } = yield* look(visit)
        yield* table.remove(visit.interaction)

        return yield* authorization.deny(
          request.target,
          new AccessDenied({ description: "the user declined" }),
        )
      }, asInteractionError)

      return Interactions.of({ show, signIn, keepAccount, consent, deny })
    }),
  )
}
