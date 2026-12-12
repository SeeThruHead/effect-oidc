import { SessionToken } from "@effect-oidc/provider/identifier/Ids"
import * as BrowserCookies from "@effect-oidc/provider/http/BrowserCookies"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { Cookies, type Headers } from "effect/http"
import { ApiKeys } from "../account/ApiKeys.ts"
import { SignedOut, Visitors } from "../pages/Visitors.ts"
import { Users } from "../users/Users.ts"
import {
  AdminsOnly,
  CurrentPerson,
  NotAllowed,
  NotSignedIn,
  SignedInOnly,
  Unavailable,
} from "./Contract.ts"

const BEARER = /^bearer (\S+)$/i

const decodeSession = Schema.decodeUnknownOption(SessionToken)

const isSignedOut = Schema.is(SignedOut)

const asAnswer = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) => (isSignedOut(error) ? new NotSignedIn() : new Unavailable()))

const makeGuard = Effect.gen(function* () {
  const keys = yield* ApiKeys
  const users = yield* Users
  const visitors = yield* Visitors

  const withKey = Effect.fnUntraced(function* (key: Redacted.Redacted) {
    const account = yield* asAnswer(keys.holderOf(key))
    const found = yield* asAnswer(Effect.transposeOption(Option.map(account, users.find)))
    const user = Option.filter(Option.flatten(found), ({ disabled }) => !disabled)
    if (Option.isNone(user)) return yield* new NotSignedIn()

    return CurrentPerson.of({ user: user.value, session: Option.none() })
  })

  const withSession = Effect.fnUntraced(function* (headers: Headers.Headers) {
    yield* visitors.checkOrigin(headers)
    const cookies = Cookies.parseHeader(headers["cookie"] ?? "")
    const token = decodeSession(cookies[BrowserCookies.session])
    if (Option.isNone(token)) return yield* new NotSignedIn()

    const { session, user } = yield* asAnswer(visitors.holding(token.value))

    return CurrentPerson.of({ user, session: Option.some(session.id) })
  })

  return Effect.fn("Guards.personFrom")(function* (headers: Headers.Headers) {
    const key = BEARER.exec(headers["authorization"] ?? "")?.[1]

    return yield* key === undefined ? withSession(headers) : withKey(Redacted.make(key))
  })
})

export const layerSignedIn = Layer.effect(
  SignedInOnly,
  Effect.gen(function* () {
    const personFrom = yield* makeGuard

    return SignedInOnly.of((effect, { headers }) =>
      Effect.flatMap(personFrom(headers), (person) =>
        Effect.provideService(effect, CurrentPerson, person),
      ),
    )
  }),
)

export const layerAdmins = Layer.effect(
  AdminsOnly,
  Effect.gen(function* () {
    const personFrom = yield* makeGuard

    return AdminsOnly.of(
      Effect.fnUntraced(function* (effect, { headers }) {
        const person = yield* personFrom(headers)
        if (!person.user.admin) return yield* new NotAllowed()

        return yield* Effect.provideService(effect, CurrentPerson, person)
      }),
    )
  }),
)
