import * as Features from "../feature/Features.ts"
import { Authorization } from "../authorization/Authorization.ts"
import type { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import { allowsGrant, type Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { Continuations } from "../authorization/Continuations.ts"
import { Reply, type Answer } from "../endpoint/Endpoint.ts"
import {
  BrowserToken,
  SecretHash,
  type AccountId,
  type ClientId,
  type GrantId,
  type Scope,
  type SessionToken,
} from "../identifier/Ids.ts"
import { nothingPerformed } from "../interaction/Interaction.ts"
import { orServerError } from "../endpoint/OAuthError.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import type { Extensions } from "../authorization/RequestExtensions.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Sessions } from "../session/Sessions.ts"
import { Subjects } from "../account/Subjects.ts"
import * as Table from "../storage/Table.ts"
import { RedirectUri } from "../identifier/Uris.ts"
import type { Outcome } from "../polling/Polling.ts"
import * as Waiting from "../polling/Waiting.ts"
import { Cause, Context, DateTime, Effect, Layer, Option, Schema, type Duration } from "effect"
import { Approvers } from "./Approvers.ts"
import { Pings } from "./internal/Pings.ts"
import { Pushes } from "./internal/Pushes.ts"
import { Requests } from "./internal/Requests.ts"

export const GRANT_TYPE = "urn:openid:params:grant-type:ciba"

export const APPROVE_PATH = "/approve"

const CONTINUATION = "ciba"

const secret = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{43}$/))

export const AuthReqId = secret.pipe(Schema.brand("AuthReqId"))
export type AuthReqId = typeof AuthReqId.Type

export const ApprovalId = secret.pipe(Schema.brand("ApprovalId"))
export type ApprovalId = typeof ApprovalId.Type

const Named = Schema.Struct({ request: SecretHash, expiresAt: Schema.DateTimeUtc })

export class ApprovalGone extends Schema.TaggedError<
  ApprovalGone,
  { readonly brand: unique symbol }
>()("ApprovalGone", {}) {
  override get message() {
    return "this request is no longer open"
  }

  get problemPage() {
    return { code: "approval_gone", status: 404 }
  }
}

export class BackchannelUnavailable extends Schema.TaggedError<
  BackchannelUnavailable,
  { readonly brand: unique symbol }
>()("BackchannelUnavailable", { cause: Schema.Defect() }) {}

export type Wanted = {
  readonly account: AccountId
  readonly scopes: ReadonlyArray<Scope>
  readonly extensions: Extensions
  readonly message: string | undefined
  readonly notice: Notice | undefined
  readonly lifetime: Duration.Duration
}

export type Notice = { readonly mode: "ping" | "push"; readonly token: string }

const noticeFor = (id: AuthReqId, notice: Notice | undefined) =>
  notice === undefined ? {} : { notice: { id, ...notice } }

const gone = new ApprovalGone()

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new BackchannelUnavailable({ cause }))

const settle = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) =>
    Cause.isNoSuchElementError(error) ? gone : new BackchannelUnavailable({ cause: error }),
  )

export class Backchannel extends Context.Service<
  Backchannel,
  {
    readonly start: (
      client: Client,
      wanted: Wanted,
    ) => Effect.Effect<AuthReqId, BackchannelUnavailable>
    readonly approved: (
      id: AuthReqId,
      client: ClientId,
    ) => Effect.Effect<Option.Option<GrantId>, BackchannelUnavailable>
    readonly poll: (
      id: AuthReqId,
      client: ClientId,
      seen: Option.Option<GrantId>,
    ) => Effect.Effect<Outcome, BackchannelUnavailable>
    readonly verify: (visit: {
      readonly approval: ApprovalId
      readonly browser: Option.Option<BrowserToken>
      readonly session: Option.Option<SessionToken>
    }) => Effect.Effect<Answer, ApprovalGone | BackchannelUnavailable>
  }
>()("@effect-oidc/provider/approval/Backchannel") {
  static readonly layer = Layer.effect(
    Backchannel,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const approvers = yield* Approvers
      const authorization = yield* Authorization
      const clients = yield* ClientRegistry
      const pings = yield* Pings
      const pushes = yield* Pushes
      const requests = yield* Requests
      const secrets = yield* Secrets
      const sessions = yield* Sessions
      const subjects = yield* Subjects
      const named = yield* Table.makeSecret("ciba-approvals", Named)
      const approveUri = `${issuer}${APPROVE_PATH}`

      const start = Effect.fn("Backchannel.start")(function* (client: Client, wanted: Wanted) {
        const { account, extensions, message, scopes } = wanted
        const now = yield* DateTime.now
        const expiresAt = DateTime.addDuration(now, wanted.lifetime)
        const id = yield* secrets.mint((text) => AuthReqId.make(text))
        const approval = yield* secrets.mint((text) => ApprovalId.make(text))
        const key = yield* secrets.hash(id)
        yield* requests.insert({
          key,
          client: client.id,
          account,
          scopes,
          extensions,
          expiresAt,
          ...noticeFor(id, wanted.notice),
          ...Waiting.unanswered,
        })
        if (wanted.notice?.mode === "push")
          yield* pushes.add(
            [{ client: client.id, id, token: wanted.notice.token, event: "RanOut" }],
            expiresAt,
          )

        yield* named.insert(approval, { request: key, expiresAt }, { expiresAt })
        yield* approvers.ask({ account, client, message, url: `${approveUri}/${approval}` })

        return id
      }, unavailable)

      const approved = Effect.fn("Backchannel.approved")(function* (
        id: AuthReqId,
        client: ClientId,
      ) {
        const key = yield* secrets.hash(id)

        return yield* requests.approved(key, client)
      }, unavailable)

      const poll = Effect.fn("Backchannel.poll")(function* (
        id: AuthReqId,
        client: ClientId,
        seen: Option.Option<GrantId>,
      ) {
        const key = yield* secrets.hash(id)

        return yield* requests.poll(key, client, seen)
      }, unavailable)

      const openAt = Effect.fnUntraced(function* (approval: ApprovalId) {
        const name = yield* named.find(approval)
        const found = yield* Effect.transposeOption(
          Option.map(name, ({ request }) => requests.open(request)),
        )

        return yield* Effect.fromOption(Option.flatten(found))
      })

      const askedOf = Effect.fnUntraced(function* (approval: ApprovalId) {
        const waiting = yield* openAt(approval)
        const account = yield* Effect.fromOption(Option.fromUndefinedOr(waiting.account))
        const found = yield* clients.find(waiting.client)
        const client = yield* Effect.fromOption(
          Option.filter(found, (known) => allowsGrant(known, GRANT_TYPE)),
        )

        return { account, client, waiting }
      })

      const requestFor = Effect.fnUntraced(function* (approval: ApprovalId) {
        const { account, client, waiting } = yield* askedOf(approval)
        const request: AuthorizationRequest = {
          client: client.id,
          responseType: GRANT_TYPE,
          target: {
            client: client.id,
            redirectUri: RedirectUri.make(approveUri),
            mode: "query",
            continuation: { name: CONTINUATION, key: waiting.key },
          },
          scopes: waiting.scopes,
          prompts: ["consent"],
          subject: yield* subjects.of(client, account),
          extensions: waiting.extensions,
        }

        return { client, request }
      })

      const verify = Effect.fn("Backchannel.verify")(function* (visit: {
        readonly approval: ApprovalId
        readonly browser: Option.Option<BrowserToken>
        readonly session: Option.Option<SessionToken>
      }) {
        const { client, request } = yield* requestFor(visit.approval)
        const session = yield* Effect.transposeOption(Option.map(visit.session, sessions.find))
        const browser = Option.isSome(visit.browser)
          ? visit.browser.value
          : yield* secrets.mint((text) => BrowserToken.make(text))
        const answered = yield* authorization.advance({
          client,
          request,
          performed: nothingPerformed,
          browser,
          session: Option.flatten(session),
        })

        return { ...answered, browser }
      }, settle)

      const tell = Effect.fnUntraced(function* ({ client, notice }: Waiting.Waiting) {
        if (notice === undefined) return

        const { id, mode, token } = notice
        yield* mode === "ping"
          ? pings.add([{ client, id, token }])
          : pushes.add([{ client, id, token, event: "Answered" }])
      })

      const told = (answered: Option.Option<Waiting.Waiting>) =>
        Effect.asVoid(Effect.transposeOption(Option.map(answered, tell)))

      const ending = (result: "allowed" | "denied" | "late") =>
        Reply.cases.Redirect.make({ location: `${approveUri}/done/${result}` })

      yield* Features.add([
        Continuations.entry(CONTINUATION, {
          granted: (key, grant) =>
            requests.approve(key, grant).pipe(
              Effect.tap(told),
              Effect.map((won) => ending(Option.isSome(won) ? "allowed" : "late")),
              orServerError,
            ),
          refused: (key) =>
            requests.deny(key).pipe(
              Effect.flatMap(told),
              Effect.catch((error) => Effect.logError(error)),
              Effect.as(ending("denied")),
            ),
        }),
      ])

      return Backchannel.of({ start, approved, poll, verify })
    }),
  )
}
