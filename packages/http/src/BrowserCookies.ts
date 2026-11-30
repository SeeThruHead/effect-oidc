import type { Answer } from "@effect-oidc/core/Endpoint"
import { HttpServerResponse } from "effect/http"

export const session = "__Host-oidc-session"

export const browser = "__Host-oidc-browser"

export const state = "__Host-oidc-state"

export type Options = { readonly stateCookie: boolean }

const attributes = { httpOnly: true, secure: true, sameSite: "lax", path: "/" } as const

const readableInFrames = { secure: true, sameSite: "none", path: "/" } as const

type Response = HttpServerResponse.HttpServerResponse

const withSession = (answer: Answer, response: Response): Response => {
  switch (answer.session._tag) {
    case "Keep":
      return response
    case "Start":
      return HttpServerResponse.setCookieUnsafe(
        response,
        session,
        answer.session.session,
        attributes,
      )
    case "End":
      return HttpServerResponse.expireCookieUnsafe(response, session, attributes)
  }
}

const withBrowser = (answer: Answer, response: Response): Response =>
  answer.browser === undefined
    ? response
    : HttpServerResponse.setCookieUnsafe(response, browser, answer.browser, attributes)

const withState = (answer: Answer, response: Response): Response => {
  switch (answer.session._tag) {
    case "Keep":
      return response
    case "Start":
      return HttpServerResponse.setCookieUnsafe(
        response,
        state,
        answer.session.id,
        readableInFrames,
      )
    case "End":
      return HttpServerResponse.expireCookieUnsafe(response, state, readableInFrames)
  }
}

export const apply = (answer: Answer, response: Response, options: Options): Response => {
  const identified = withBrowser(answer, withSession(answer, response))

  return options.stateCookie ? withState(answer, identified) : identified
}
