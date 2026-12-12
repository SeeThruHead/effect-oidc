import * as Features from "../feature/Features.ts"
import type { Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { SignInHolders } from "../interaction/SignInHolders.ts"
import { IdTokens, type VerifiedHint } from "../token/IdTokens.ts"
import { BrowserToken, ClientId, InteractionId, SecretHash } from "../identifier/Ids.ts"
import { InvalidRequest, orServerError } from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Sessions, type Session } from "../session/Sessions.ts"
import * as Table from "../storage/Table.ts"
import { Array, Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { Logout, type Frames } from "./Logout.ts"
import { postLogoutRedirectUris } from "./internal/LogoutClient.ts"

const PATH = "/end-session"

const decodeRequest = Parameters.decode(
  Schema.Struct({
    id_token_hint: Schema.optionalKey(Schema.String),
    client_id: Schema.optionalKey(ClientId),
    post_logout_redirect_uri: Schema.optionalKey(Schema.String),
    state: Schema.optionalKey(Schema.String),
  }),
)

const Confirmation = Schema.Struct({
  browser: SecretHash,
  next: Schema.optionalKey(Schema.String),
  expiresAt: Schema.DateTimeUtc,
})

export class ConfirmationGone extends Schema.TaggedError<
  ConfirmationGone,
  { readonly brand: unique symbol }
>()("ConfirmationGone", {}) {
  override get message() {
    return "this sign-out is no longer open; start again from the app"
  }
}

export class LogoutUnavailable extends Schema.TaggedError<
  LogoutUnavailable,
  { readonly brand: unique symbol }
>()("LogoutUnavailable", { cause: Schema.Defect() }) {}

export type Visit = {
  readonly interaction: InteractionId
  readonly call: Pick<Endpoint.Call, "browser" | "session">
}

const gone = new ConfirmationGone()

const isGone = Schema.is(ConfirmationGone)

const withState = (uri: string, state: string | undefined): string => {
  if (state === undefined) return uri

  return `${uri}${uri.includes("?") ? "&" : "?"}${new URLSearchParams({ state }).toString()}`
}

const loggedOut = (frames: Frames, next: string | undefined): Endpoint.Answer => ({
  session: Endpoint.SessionChange.cases.End.make({}),
  reply:
    next !== undefined && frames.length === 0
      ? Endpoint.Reply.cases.Redirect.make({ location: next })
      : Endpoint.Reply.cases.LoggedOut.make({ frames, ...(next === undefined ? {} : { next }) }),
})

const asConfirmationError = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) =>
    isGone(error) ? error : new LogoutUnavailable({ cause: error }),
  )

const isAbout = (session: Session, hint: Option.Option<VerifiedHint>): boolean =>
  Option.exists(
    Option.flatMap(hint, (verified) => verified.session),
    (id) => id === session.id,
  )

export class EndSessionEndpoint extends Context.Service<
  EndSessionEndpoint,
  {
    readonly nextOf: (
      visit: Visit,
    ) => Effect.Effect<Option.Option<string>, ConfirmationGone | LogoutUnavailable>
    readonly confirm: (
      visit: Visit,
    ) => Effect.Effect<Endpoint.Answer, ConfirmationGone | LogoutUnavailable>
  }
>()("@effect-oidc/provider/logout/EndSessionEndpoint") {
  static readonly layer = Layer.effect(
    EndSessionEndpoint,
    Effect.gen(function* () {
      const { issuer, lifetimes } = yield* ProviderConfig
      const clients = yield* ClientRegistry
      const idTokens = yield* IdTokens
      const logout = yield* Logout
      const holders = yield* Features.view(SignInHolders)
      const secrets = yield* Secrets
      const sessions = yield* Sessions
      const confirmations = yield* Table.makeSecret("logouts", Confirmation)

      const clientFor = Effect.fnUntraced(function* (
        named: Option.Option<ClientId>,
        hint: Option.Option<VerifiedHint>,
      ) {
        const hinted = Option.map(hint, ({ client }) => client)
        const both = Option.all([named, hinted])
        if (Option.exists(both, ([one, two]) => one !== two))
          return yield* new InvalidRequest({ description: "client_id is not the hint's client" })

        const found = yield* Effect.transposeOption(
          Option.map(
            Option.orElse(named, () => hinted),
            (id) => clients.find(id),
          ),
        )
        if (Option.isSome(found) && Option.isNone(found.value))
          return yield* new InvalidRequest({ description: "the client is unknown" })

        return Option.flatten(found)
      })

      const nextFor = Effect.fnUntraced(function* (
        client: Option.Option<Client>,
        uri: string | undefined,
        state: string | undefined,
      ) {
        if (uri === undefined) return undefined
        if (Option.isNone(client))
          return yield* new InvalidRequest({
            description: "id_token_hint is required to return to an app",
          })
        if (!postLogoutRedirectUris(client.value).some((registered) => registered === uri))
          return yield* new InvalidRequest({
            description: "post_logout_redirect_uri is not registered",
          })

        return withState(uri, state)
      })

      const sessionOf = Effect.fnUntraced(function* (call: Pick<Endpoint.Call, "session">) {
        const found = yield* Effect.transposeOption(
          Option.map(Option.fromUndefinedOr(call.session), sessions.find),
        )

        return Option.flatten(found)
      })

      const askToConfirm = Effect.fnUntraced(function* (
        call: Endpoint.Call,
        next: string | undefined,
      ) {
        const browser = call.browser ?? (yield* secrets.mint((text) => BrowserToken.make(text)))
        const id = yield* secrets.mint((text) => InteractionId.make(text))
        const hash = yield* secrets.hash(browser)
        const now = yield* DateTime.now
        const expiresAt = DateTime.addDuration(now, lifetimes.interaction)

        yield* confirmations.insert(
          id,
          { browser: hash, expiresAt, ...(next === undefined ? {} : { next }) },
          { expiresAt },
        )

        return {
          ...Endpoint.answer(Endpoint.Reply.cases.ConfirmLogout.make({ interaction: id })),
          browser,
        }
      })

      const leaving = Effect.fnUntraced(function* (
        { browser }: Pick<Endpoint.Call, "browser">,
        answered: Endpoint.Answer,
      ) {
        const all = yield* holders.all
        if (browser === undefined) return answered

        const started = yield* Effect.forEach(all, (holder) => holder.drop(browser))
        yield* Effect.forEach(Array.getSomes(started), logout.end, { discard: true })

        return answered
      })

      const endSession = Effect.fn("EndSessionEndpoint.endSession")(function* (
        call: Endpoint.Call,
      ) {
        const parameters = yield* Parameters.fromPairs(call.parameters)
        const request = yield* decodeRequest(parameters)
        const hint = yield* Effect.transposeOption(
          Option.map(Option.fromUndefinedOr(request.id_token_hint), idTokens.verifyHint),
        )
        const client = yield* clientFor(Option.fromUndefinedOr(request.client_id), hint)
        const next = yield* nextFor(client, request.post_logout_redirect_uri, request.state)
        const session = yield* sessionOf(call)
        if (Option.isNone(session)) return yield* leaving(call, loggedOut([], next))
        if (!isAbout(session.value, hint)) return yield* askToConfirm(call, next)

        const frames = yield* logout.end(session.value)

        return yield* leaving(call, loggedOut(frames, next))
      }, orServerError)

      const open = Effect.fnUntraced(function* (visit: Visit) {
        const found = yield* confirmations.find(visit.interaction)
        if (Option.isNone(found) || visit.call.browser === undefined) return yield* gone

        const browser = yield* secrets.hash(visit.call.browser)
        const now = yield* DateTime.now
        if (found.value.browser !== browser) return yield* gone
        if (!DateTime.isLessThan(now, found.value.expiresAt)) return yield* gone

        return found.value
      })

      const confirm = Effect.fn("EndSessionEndpoint.confirm")(function* (visit: Visit) {
        const { next } = yield* open(visit)
        yield* confirmations.remove(visit.interaction)
        const session = yield* sessionOf(visit.call)
        if (Option.isNone(session)) return yield* leaving(visit.call, loggedOut([], next))

        const frames = yield* logout.end(session.value)

        return yield* leaving(visit.call, loggedOut(frames, next))
      }, asConfirmationError)

      const nextOf = Effect.fn("EndSessionEndpoint.nextOf")(function* (visit: Visit) {
        const { next } = yield* open(visit)

        return Option.fromUndefinedOr(next)
      }, asConfirmationError)

      yield* Features.add(
        Endpoint.features(
          {
            name: "end_session",
            path: PATH,
            methods: ["GET", "POST"],
            handle: (call) =>
              Effect.catch(endSession(call), (error) => Effect.succeed(Endpoint.refused(error))),
          },
          Effect.succeed({ end_session_endpoint: `${issuer}${PATH}` }),
        ),
      )

      return EndSessionEndpoint.of({ confirm, nextOf })
    }),
  )
}
