import { Array, Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { Authorization } from "../authorization/Authorization.ts"
import type { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import type { Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { Consents } from "./Consents.ts"
import { answer, Reply, SessionChange, type Answer } from "../endpoint/Endpoint.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Endings } from "../account/Endings.ts"
import * as Features from "../feature/Features.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { SignInHolders } from "./SignInHolders.ts"
import type { SignIn } from "../grant/Grant.ts"
import {
  Scope,
  type BrowserToken,
  type InteractionId,
  type SessionToken,
} from "../identifier/Ids.ts"
import {
  accountOf,
  Interaction,
  isConsent,
  isLogin,
  type Performed,
  type Question,
} from "./Interaction.ts"
import { AccessDenied } from "../endpoint/OAuthError.ts"
import { RequestExtensions } from "../authorization/RequestExtensions.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Sessions, type Session } from "../session/Sessions.ts"
import * as Table from "../storage/Table.ts"

export class InteractionGone extends Schema.TaggedError<
  InteractionGone,
  { readonly brand: unique symbol }
>()("InteractionGone", { next: Schema.optionalKey(Schema.String) }) {
  override get message() {
    return "this sign-in is no longer open; start again from the app"
  }
}

export class InteractionsUnavailable extends Schema.TaggedError<
  InteractionsUnavailable,
  { readonly brand: unique symbol }
>()("InteractionsUnavailable", { cause: Schema.Defect() }) {}

export class SignInHeld extends Schema.TaggedError<SignInHeld, { readonly brand: unique symbol }>()(
  "SignInHeld",
  { app: Schema.String },
) {
  override get message() {
    return `you are signed in, but ${this.app} asked too long ago; go back to it to go on`
  }

  get problemPage() {
    return { code: "signed_in", status: 200, title: "You are signed in" }
  }
}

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
  readonly expiresAt: DateTime.Utc
}

type Opened = Omit<Shown, "details"> & {
  readonly performed: Performed
  readonly browser: BrowserToken
  readonly session: Option.Option<Session>
  readonly isLate: boolean
}

const decodeInitiation = Schema.decodeUnknownOption(Schema.Struct({ initiate_login_uri: WebUrl }))

const withIssuer = (uri: string, issuer: string): string => {
  const location = new URL(uri)
  const query = new URLSearchParams([...location.searchParams.entries(), ["iss", issuer]])

  return `${location.origin}${location.pathname}?${query.toString()}`
}

const gone = new InteractionGone({})

const isGone = Schema.is(InteractionGone)

const found = <A, E>(effect: Effect.Effect<Option.Option<A>, E>) =>
  Effect.flatMap(effect, Option.match({ onNone: () => Effect.fail(gone), onSome: Effect.succeed }))

const asInteraction = (error: Readonly<Record<"_tag", string>>): InteractionError =>
  isGone(error) ? error : new InteractionsUnavailable({ cause: error })

const asInteractionError = Effect.mapError(asInteraction)

const isHeld = Schema.is(SignInHeld)

const answersAs = (session: Option.Option<Session>, question: Question): boolean => {
  if (isLogin(question)) return true
  const account = accountOf(question)

  return Option.exists(session, (current) => current.signIn.account === account)
}

export class Interactions extends Context.Service<
  Interactions,
  {
    readonly show: (visit: Visit) => Effect.Effect<Shown, InteractionError>
    readonly signIn: (
      visit: Visit,
      signIn: Omit<SignIn, "at">,
    ) => Effect.Effect<Answer, InteractionError | SignInHeld>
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
      const { issuer } = yield* ProviderConfig
      const authorization = yield* Authorization
      const holders = yield* Features.view(SignInHolders)
      const clients = yield* ClientRegistry
      const consents = yield* Consents
      const extensions = yield* RequestExtensions
      const endings = yield* Endings
      const secrets = yield* Secrets
      const sessions = yield* Sessions
      const table = yield* Table.makeSecret("interactions", Interaction)

      const startOf = ({ metadata }: Client): { readonly next?: string } =>
        Option.match(decodeInitiation(metadata), {
          onNone: () => ({}),
          onSome: ({ initiate_login_uri }) => ({ next: withIssuer(initiate_login_uri, issuer) }),
        })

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

        const { performed, question, request } = interaction
        const isLate = !DateTime.isLessThan(now, interaction.expiresAt)
        const held = yield* holders.all
        const client = yield* found(clients.find(request.client))
        if (isLate && (held.length === 0 || isConsent(question)))
          return yield* new InteractionGone(startOf(client))

        const opened: Opened = {
          expiresAt: interaction.expiresAt,
          client,
          request,
          performed,
          question,
          browser,
          session: yield* sessionOf(visit.session),
          isLate,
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

      const takeInTime = Effect.fnUntraced(function* (visit: Visit, asked: ReadonlyArray<string>) {
        const { isLate } = yield* look(visit)
        if (isLate) return yield* gone

        return yield* take(visit, asked)
      })

      const hold = Effect.fnUntraced(function* (
        { browser, client, request }: Opened,
        signIn: SignIn,
      ) {
        const all = yield* holders.all
        yield* Effect.forEach(all, (holder) => holder.hold({ browser, request, signIn }), {
          discard: true,
        })
        const { next } = startOf(client)
        if (next === undefined) return yield* new SignInHeld({ app: client.name })

        return answer(Reply.cases.Redirect.make({ location: next }))
      })

      const dropHeld = Effect.fnUntraced(function* (browser: BrowserToken) {
        const all = yield* holders.all
        const started = yield* Effect.forEach(all, (holder) => holder.drop(browser))
        yield* Effect.forEach(Array.getSomes(started), sessions.end, { discard: true })
      })

      const show = Effect.fn("Interactions.show")(function* (visit: Visit) {
        const { client, expiresAt, question, request } = yield* look(visit)
        const details = yield* extensions.describe(request.extensions)

        return { client, question, request, details, expiresAt }
      }, asInteractionError)

      const signIn = Effect.fn("Interactions.signIn")(
        function* (visit: Visit, details: Omit<SignIn, "at">) {
          const opened = yield* take(visit, ["Login", "Account"])
          const at = yield* DateTime.now
          const { times } = yield* endings.of(details.account)
          const signedIn: SignIn = { ...details, at, asOf: details.asOf ?? times }
          if (opened.isLate) return yield* hold(opened, signedIn)

          yield* dropHeld(opened.browser)
          const { session, token } = yield* sessions.start(signedIn)
          yield* Effect.transposeOption(Option.map(opened.session, (old) => sessions.end(old)))

          const answered = yield* authorization.advance({
            ...opened,
            performed: { ...opened.performed, login: true },
            session: Option.some(session),
          })

          return {
            ...answered,
            session: SessionChange.cases.Start.make({ session: token, id: session.id }),
          }
        },
        Effect.mapError((error) => (isHeld(error) ? error : asInteraction(error))),
      )

      const keepAccount = Effect.fn("Interactions.keepAccount")(function* (visit: Visit) {
        const opened = yield* takeInTime(visit, ["Account"])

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
        const { isLate, request } = yield* look(visit)
        if (isLate) return yield* gone
        yield* table.remove(visit.interaction)

        return yield* authorization.deny(
          request.target,
          new AccessDenied({ description: "the user declined" }),
        )
      }, asInteractionError)

      return Interactions.of({ show, signIn, keepAccount, consent, deny })
    }),
  ).pipe(Layer.provide(Endings.layer))
}
