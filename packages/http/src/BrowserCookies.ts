import type { Answer } from "@effect-oidc/core/Endpoint"
import { HttpServerResponse } from "effect/http"

export const session = "__Host-oidc-session"

export const browser = "__Host-oidc-browser"

const attributes = { httpOnly: true, secure: true, sameSite: "lax", path: "/" } as const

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

export const apply = (answer: Answer, response: Response): Response =>
  withBrowser(answer, withSession(answer, response))
