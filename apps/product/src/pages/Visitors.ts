import type { SessionToken } from "@effect-oidc/provider/identifier/Ids"
import {
  Sessions,
  type Session,
  type SessionsUnavailable,
} from "@effect-oidc/provider/session/Sessions"
import { addressOf } from "@effect-oidc/provider/http/ClientAddress"
import { browserOf } from "@effect-oidc/provider/http/HttpEndpoints"
import type { Origin } from "@effect-oidc/webauthn/Ids"
import { Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import { HttpServerRequest, type Headers } from "effect/http"
import { NotAllowed, Refused } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import type { Seen } from "../audit/AuditLog.ts"
import type { User } from "../users/User.ts"
import { Users, type UsersUnavailable } from "../users/Users.ts"

const LONGEST_AGENT = 300

const RECENT = Duration.minutes(15)

export class SignedOut extends Schema.TaggedError<SignedOut, { readonly brand: unique symbol }>()(
  "SignedOut",
  {},
) {
  override get message() {
    return "you are signed out; use a sign-in link, or sign in from one of your apps"
  }

  get problemPage() {
    return { code: "signed_out", status: 401 }
  }
}

const isFromOurPages = (headers: Headers.Headers, origin: Origin): boolean => {
  if (headers["sec-fetch-site"] === "same-origin") return true

  return headers["origin"] === origin
}

export type SignedIn = { readonly user: User; readonly session: Session }

export class Visitors extends Context.Service<
  Visitors,
  {
    readonly seen: (request: HttpServerRequest.HttpServerRequest) => Seen
    readonly placeOf: (request: HttpServerRequest.HttpServerRequest) => Option.Option<string>
    readonly checkOrigin: (headers: Headers.Headers) => Effect.Effect<void, NotAllowed>
    readonly fromOurPages: Effect.Effect<void, NotAllowed, HttpServerRequest.HttpServerRequest>
    readonly holding: (
      token: SessionToken,
    ) => Effect.Effect<SignedIn, SignedOut | SessionsUnavailable | UsersUnavailable>
    readonly signedIn: (
      request: HttpServerRequest.HttpServerRequest,
    ) => Effect.Effect<SignedIn, SignedOut | SessionsUnavailable | UsersUnavailable>
    readonly recentlySignedIn: (
      request: HttpServerRequest.HttpServerRequest,
    ) => Effect.Effect<SignedIn, Refused | SignedOut | SessionsUnavailable | UsersUnavailable>
  }
>()("@effect-oidc/product/Visitors") {
  static readonly layer = Layer.effect(
    Visitors,
    Effect.gen(function* () {
      const { origin, trustedProxies } = yield* Settings
      const sessions = yield* Sessions
      const users = yield* Users

      const placeOf = (request: HttpServerRequest.HttpServerRequest) =>
        addressOf(request, trustedProxies)

      const seen = (request: HttpServerRequest.HttpServerRequest): Seen => ({
        address: Option.getOrElse(placeOf(request), () => ""),
        agent: (request.headers["user-agent"] ?? "").slice(0, LONGEST_AGENT),
      })

      const holding = Effect.fn("Visitors.holding")(function* (token: SessionToken) {
        const session = yield* sessions.find(token)
        if (Option.isNone(session)) return yield* new SignedOut()

        const user = yield* users.find(session.value.signIn.account)
        const enabled = Option.filter(user, ({ disabled }) => !disabled)
        if (Option.isNone(enabled)) return yield* new SignedOut()

        return { user: enabled.value, session: session.value }
      })

      const signedIn = Effect.fn("Visitors.signedIn")(function* (
        request: HttpServerRequest.HttpServerRequest,
      ) {
        const { session: token } = browserOf(request)
        if (token === undefined) return yield* new SignedOut()

        return yield* holding(token)
      })

      const recentlySignedIn = Effect.fn("Visitors.recentlySignedIn")(function* (
        request: HttpServerRequest.HttpServerRequest,
      ) {
        const { session, user } = yield* signedIn(request)
        const now = yield* DateTime.now
        const oldest = DateTime.subtractDuration(now, RECENT)
        if (DateTime.isLessThan(session.signIn.at, oldest))
          return yield* new Refused({ reason: "sign in again first, at /sign-in" })

        return { session, user }
      })

      const checkOrigin = Effect.fn("Visitors.checkOrigin")(function* (headers: Headers.Headers) {
        if (!isFromOurPages(headers, origin)) return yield* new NotAllowed()
      })

      const fromOurPages = Effect.flatMap(HttpServerRequest.HttpServerRequest, ({ headers }) =>
        checkOrigin(headers),
      )

      return Visitors.of({
        seen,
        placeOf,
        checkOrigin,
        fromOurPages,
        holding,
        signedIn,
        recentlySignedIn,
      })
    }),
  )
}
