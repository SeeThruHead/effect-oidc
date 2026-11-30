import { Effect } from "effect"
import { HttpServerResponse } from "effect/http"
import { pageHeaders } from "@effect-oidc/http/Replies"
import type { Pages } from "./Pages.ts"

type Problem = { readonly _tag: string; readonly message: string }

const goneTags = new Set(["InteractionGone", "ConfirmationGone"])

const isGone = (problem: Problem): boolean => goneTags.has(problem._tag)

export const html = (text: string, status: number) =>
  HttpServerResponse.text(text, {
    status,
    contentType: "text/html; charset=utf-8",
    headers: pageHeaders("'none'"),
  })

const pageFor = (pages: Pages["Service"], problem: Problem) =>
  isGone(problem)
    ? html(pages.error({ code: "interaction_gone", description: problem.message }), 410)
    : html(pages.error({ code: "server_error", description: "try again in a moment" }), 500)

export const shown =
  (pages: Pages["Service"]) =>
  <E extends Problem, R>(handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>) =>
    handler.pipe(
      Effect.tapError((problem) => (isGone(problem) ? Effect.void : Effect.logError(problem))),
      Effect.catch((problem) => Effect.succeed(pageFor(pages, problem))),
    )
