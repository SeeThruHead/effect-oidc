import { SessionToken } from "@effect-oidc/core/Ids"
import * as BrowserCookies from "@effect-oidc/http/BrowserCookies"
import { Effect, Layer, Option, Schema } from "effect"
import { Cookies, type Headers } from "effect/http"
import { Settings } from "../app/Settings.ts"
import { Visitors, type SignedIn } from "../pages/Visitors.ts"
import {
  AdminsOnly,
  CurrentPerson,
  NotAllowed,
  NotSignedIn,
  SignedInOnly,
  Unavailable,
} from "./Contract.ts"

const decodeSession = Schema.decodeUnknownOption(SessionToken)

const makeGuard = Effect.gen(function* () {
  const { origin } = yield* Settings
  const visitors = yield* Visitors

  return Effect.fn("Guards.personFrom")(function* (headers: Headers.Headers) {
    if (headers["origin"] !== origin) return yield* new NotAllowed()

    const cookies = Cookies.parseHeader(headers["cookie"] ?? "")
    const token = decodeSession(cookies[BrowserCookies.session])
    if (Option.isNone(token)) return yield* new NotSignedIn()

    return yield* visitors
      .holding(token.value)
      .pipe(
        Effect.mapError((error) =>
          error._tag === "SignedOut" ? new NotSignedIn() : new Unavailable(),
        ),
      )
  })
})

const person = ({ session, user }: SignedIn) => CurrentPerson.of({ user, session: session.id })

export const layerSignedIn = Layer.effect(
  SignedInOnly,
  Effect.gen(function* () {
    const personFrom = yield* makeGuard

    return SignedInOnly.of((effect, { headers }) =>
      Effect.flatMap(personFrom(headers), (signedIn) =>
        Effect.provideService(effect, CurrentPerson, person(signedIn)),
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
        const signedIn = yield* personFrom(headers)
        if (!signedIn.user.admin) return yield* new NotAllowed()

        return yield* Effect.provideService(effect, CurrentPerson, person(signedIn))
      }),
    )
  }),
)
