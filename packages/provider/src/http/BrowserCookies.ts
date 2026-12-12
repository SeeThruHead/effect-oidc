import { SessionChange, type Answer } from "../endpoint/Endpoint.ts"
import { HttpServerResponse } from "effect/http"

export const session = "__Host-oidc-session"

export const browser = "__Host-oidc-browser"

export const state = "__Host-oidc-state"

export type Options = { readonly stateCookie: boolean }

const attributes = { httpOnly: true, secure: true, sameSite: "lax", path: "/" } as const

const readableInFrames = { secure: true, sameSite: "none", path: "/" } as const

type Response = HttpServerResponse.HttpServerResponse

const withSession = (answer: Answer, response: Response): Response =>
  SessionChange.match(answer.session, {
    Keep: () => response,
    Start: (started) =>
      HttpServerResponse.setCookieUnsafe(response, session, started.session, attributes),
    End: () => HttpServerResponse.expireCookieUnsafe(response, session, attributes),
  })

const withBrowser = (answer: Answer, response: Response): Response =>
  answer.browser === undefined
    ? response
    : HttpServerResponse.setCookieUnsafe(response, browser, answer.browser, attributes)

const withState = (answer: Answer, response: Response): Response =>
  SessionChange.match(answer.session, {
    Keep: () => response,
    Start: ({ id }) => HttpServerResponse.setCookieUnsafe(response, state, id, readableInFrames),
    End: () => HttpServerResponse.expireCookieUnsafe(response, state, readableInFrames),
  })

export const apply = (answer: Answer, response: Response, options: Options): Response => {
  const identified = withBrowser(answer, withSession(answer, response))

  return options.stateCookie ? withState(answer, identified) : identified
}
