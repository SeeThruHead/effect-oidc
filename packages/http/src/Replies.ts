import type { Reply } from "@effect-oidc/core/Endpoint"
import type { InteractionId } from "@effect-oidc/core/Ids"
import { HttpServerResponse, type HttpRouter } from "effect/http"
import { escape } from "./Html.ts"

export type Pages = {
  readonly interactionUrl: (interaction: InteractionId) => string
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

const SUBMIT = "document.forms[0].submit()"

const SUBMIT_HASH = "sha256-ePniVEkSivX/c7XWBGafqh8tSpiRrKiqYeqbG7N1TOE="

export const pageHeaders = (script: string): Readonly<Record<string, string>> => ({
  ...neverStored,
  "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; script-src ${script}; frame-ancestors 'none'; base-uri 'none'`,
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
})

const hidden = ([name, value]: readonly [string, string]): string =>
  `<input type="hidden" name="${escape(name)}" value="${escape(value)}">`

const autoSubmit = ({ action, fields }: Extract<Reply, { readonly _tag: "AutoSubmit" }>): string =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Continue</title></head><body><form method="post" action="${escape(action)}">${Object.entries(fields).map(hidden).join("")}<noscript><button>Continue</button></noscript></form><script>${SUBMIT}</script></body></html>`

const challenge = ({ code, description, scheme }: Failed): string =>
  code === "" ? scheme : `${scheme} error="${code}", error_description="${description}"`

const bodyOf = ({ code, description }: Failed) =>
  code === "" ? {} : { error: code, error_description: description }

const failedResponse = (reply: Failed): Response => {
  const status = statuses[reply.standing]
  const response = HttpServerResponse.jsonUnsafe(bodyOf(reply), { status, headers: neverStored })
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
    case "Created":
      return HttpServerResponse.jsonUnsafe(reply.body, { status: 201, headers: neverStored })
    case "Empty":
      return HttpServerResponse.empty({ status: 200, headers: neverStored })
    case "Redirect":
      return HttpServerResponse.redirect(reply.location, { status: 303, headers: neverStored })
    case "AutoSubmit":
      return HttpServerResponse.text(autoSubmit(reply), {
        contentType: "text/html; charset=utf-8",
        headers: pageHeaders(`'${SUBMIT_HASH}'`),
      })
    case "Interact":
      return HttpServerResponse.redirect(pages.interactionUrl(reply.interaction), {
        status: 303,
        headers: neverStored,
      })
    case "Failed":
      return failedResponse(reply)
    case "Refused":
      return HttpServerResponse.text(pages.errorPage(reply), {
        status: 400,
        contentType: "text/html; charset=utf-8",
        headers: pageHeaders("'none'"),
      })
  }
}
