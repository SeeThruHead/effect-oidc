import { Reply } from "../endpoint/Endpoint.ts"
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

type Failed = typeof Reply.cases.Failed.Type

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

const autoSubmit = ({ action, fields }: typeof Reply.cases.AutoSubmit.Type): string =>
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

export const responseTo = (reply: Reply, pages: Pages): Response =>
  Reply.match(reply, {
    Document: (document) =>
      HttpServerResponse.jsonUnsafe(document.body, {
        headers: document.caching === "Public" ? published : neverStored,
      }),
    Signed: (signed) =>
      HttpServerResponse.text(signed.token, {
        contentType: "application/jwt",
        headers: neverStored,
      }),
    Created: (created) =>
      HttpServerResponse.jsonUnsafe(created.body, { status: 201, headers: neverStored }),
    Empty: () => HttpServerResponse.empty({ status: 200, headers: neverStored }),
    Deleted: () => HttpServerResponse.empty({ status: 204, headers: neverStored }),
    Redirect: (redirect) =>
      HttpServerResponse.redirect(redirect.location, { status: 303, headers: neverStored }),
    AutoSubmit: (form) =>
      HttpServerResponse.text(autoSubmit(form), {
        contentType: "text/html; charset=utf-8",
        headers: pageHeaders({ script: Scripts.submit.source, forms: formsTo(form.action) }),
      }),
    Interact: (interact) =>
      HttpServerResponse.redirect(pages.interactionUrl(interact.interaction), {
        status: 303,
        headers: neverStored,
      }),
    ConfirmLogout: (confirm) =>
      HttpServerResponse.redirect(pages.logoutUrl(confirm.interaction), {
        status: 303,
        headers: neverStored,
      }),
    LoggedOut: (loggedOut) =>
      HttpServerResponse.text(
        pages.loggedOutPage({ frames: loggedOut.frames, next: loggedOut.next }),
        {
          contentType: "text/html; charset=utf-8",
          headers: pageHeaders({
            script: Scripts.leaveOnceLoaded.source,
            frames: loggedOut.frames,
          }),
        },
      ),
    Failed: failedResponse,
    Refused: (refused) =>
      HttpServerResponse.text(pages.errorPage(refused), {
        status: 400,
        contentType: "text/html; charset=utf-8",
        headers: pageHeaders(closedPage),
      }),
  })
