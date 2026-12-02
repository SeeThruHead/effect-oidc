import type { Reply } from "../endpoint/Endpoint.ts"
import type { InteractionId } from "../identifier/Ids.ts"
import { HttpServerResponse, type HttpRouter } from "effect/http"
import { escape } from "./Html.ts"
import * as Scripts from "../internal/Scripts.ts"

export type Pages = {
  readonly interactionUrl: (interaction: InteractionId) => string
  readonly logoutUrl: (interaction: InteractionId) => string
  readonly loggedOutPage: (view: {
    readonly frames: ReadonlyArray<string>
    readonly next: string | undefined
  }) => string
  readonly errorPage: (error: { readonly code: string; readonly description: string }) => string
}

type Failed = Extract<Reply, { readonly _tag: "Failed" }>

type Response = HttpServerResponse.HttpServerResponse

const statuses: { readonly [S in Failed["standing"]]: number } = {
  BadRequest: 400,
  Unauthenticated: 401,
  Unauthorized: 401,
  Forbidden: 403,
  Unavailable: 500,
}

const neverStored = { "cache-control": "no-store", pragma: "no-cache" }

const published = { "cache-control": "public, max-age=300" }

const frameSources = (frames: ReadonlyArray<string>): string =>
  frames.length === 0 ? "'none'" : frames.map((frame) => new URL(frame).origin).join(" ")

export type PagePolicy = {
  readonly script: string
  readonly connect?: string
  readonly frames?: ReadonlyArray<string>
  readonly forms?: string
}

export const formsTo = (address: string): string => {
  const { protocol } = new URL(address)

  return protocol === "https:" ? "'self' https:" : `'self' https: ${protocol}`
}

export const closedPage: PagePolicy = { script: "'none'" }

export const pageHeaders = ({
  connect = "'none'",
  forms = "'self'",
  frames = [],
  script,
}: PagePolicy): Readonly<Record<string, string>> => ({
  ...neverStored,
  "content-security-policy": `default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; script-src ${script}; connect-src ${connect}; frame-src ${frameSources(frames)}; form-action ${forms}; frame-ancestors 'none'; base-uri 'none'`,
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
})

const hidden = ([name, value]: readonly [string, string]): string =>
  `<input type="hidden" name="${escape(name)}" value="${escape(value)}">`

const autoSubmit = ({ action, fields }: Extract<Reply, { readonly _tag: "AutoSubmit" }>): string =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Continue</title></head><body><form method="post" action="${escape(action)}">${Object.entries(fields).map(hidden).join("")}<noscript><button>Continue</button></noscript></form><script>${Scripts.submit.code}</script></body></html>`

const challenge = ({ code, description, scheme }: Failed): string =>
  code === "" ? scheme : `${scheme} error="${code}", error_description="${description}"`

const bodyOf = ({ code, description }: Failed) =>
  code === "" ? {} : { error: code, error_description: description }

const headersOf = ({ nonce }: Failed) =>
  nonce === undefined ? neverStored : { ...neverStored, "dpop-nonce": nonce }

const failedResponse = (reply: Failed): Response => {
  const status = statuses[reply.standing]
  const headers = headersOf(reply)
  const response = HttpServerResponse.jsonUnsafe(bodyOf(reply), { status, headers })
  if (status !== 401 && status !== 403) return response

  return HttpServerResponse.setHeader(response, "www-authenticate", challenge(reply))
}

export const unreadable: Response = HttpServerResponse.jsonUnsafe(
  { error: "invalid_request", error_description: "the request could not be read" },
  { status: 400, headers: neverStored },
)

export const pathOf = (path: string): HttpRouter.PathInput => `/${path.slice(1)}`

export const responseTo = (reply: Reply, pages: Pages): Response => {
  switch (reply._tag) {
    case "Document":
      return HttpServerResponse.jsonUnsafe(reply.body, {
        headers: reply.caching === "Public" ? published : neverStored,
      })
    case "Signed":
      return HttpServerResponse.text(reply.token, {
        contentType: "application/jwt",
        headers: neverStored,
      })
    case "Created":
      return HttpServerResponse.jsonUnsafe(reply.body, { status: 201, headers: neverStored })
    case "Empty":
      return HttpServerResponse.empty({ status: 200, headers: neverStored })
    case "Deleted":
      return HttpServerResponse.empty({ status: 204, headers: neverStored })
    case "Redirect":
      return HttpServerResponse.redirect(reply.location, { status: 303, headers: neverStored })
    case "AutoSubmit":
      return HttpServerResponse.text(autoSubmit(reply), {
        contentType: "text/html; charset=utf-8",
        headers: pageHeaders({ script: Scripts.submit.source, forms: formsTo(reply.action) }),
      })
    case "Interact":
      return HttpServerResponse.redirect(pages.interactionUrl(reply.interaction), {
        status: 303,
        headers: neverStored,
      })
    case "ConfirmLogout":
      return HttpServerResponse.redirect(pages.logoutUrl(reply.interaction), {
        status: 303,
        headers: neverStored,
      })
    case "LoggedOut":
      return HttpServerResponse.text(
        pages.loggedOutPage({ frames: reply.frames, next: reply.next }),
        {
          contentType: "text/html; charset=utf-8",
          headers: pageHeaders({ script: Scripts.leaveOnceLoaded.source, frames: reply.frames }),
        },
      )
    case "Failed":
      return failedResponse(reply)
    case "Refused":
      return HttpServerResponse.text(pages.errorPage(reply), {
        status: 400,
        contentType: "text/html; charset=utf-8",
        headers: pageHeaders(closedPage),
      })
  }
}
