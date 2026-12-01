import { closedPage, pageHeaders, type PagePolicy } from "../http/Replies.ts"
import { Effect, Option, Schema } from "effect"
import { HttpServerResponse } from "effect/http"
import type { Pages } from "./Pages.ts"

export const ProblemPage = Schema.Struct({
  code: Schema.String,
  status: Schema.Int,
  title: Schema.optionalKey(Schema.String),
})
export type ProblemPage = typeof ProblemPage.Type

type Problem = { readonly _tag: string; readonly message: string }

const gone: ProblemPage = { code: "interaction_gone", status: 410 }

const known: Readonly<Record<string, ProblemPage>> = {
  InteractionGone: gone,
  ConfirmationGone: gone,
}

const decodePresented = Schema.decodeUnknownOption(Schema.Struct({ problemPage: ProblemPage }))

const decodeNext = Schema.decodeUnknownOption(Schema.Struct({ next: Schema.String }))

const nextOf = (problem: Problem) =>
  Option.getOrElse(decodeNext(problem), (): { readonly next?: string } => ({}))

const pageOf = (problem: Problem): Option.Option<ProblemPage> =>
  Option.orElse(Option.fromUndefinedOr(known[problem._tag]), () =>
    Option.map(decodePresented(problem), ({ problemPage }) => problemPage),
  )

export const html = (text: string, status: number, policy: PagePolicy = closedPage) =>
  HttpServerResponse.text(text, {
    status,
    contentType: "text/html; charset=utf-8",
    headers: pageHeaders(policy),
  })

const responseFor = (pages: Pages["Service"], problem: Problem) =>
  Option.match(pageOf(problem), {
    onNone: () =>
      html(pages.error({ code: "server_error", description: "try again in a moment" }), 500),
    onSome: ({ status, ...page }) =>
      html(pages.error({ ...page, ...nextOf(problem), description: problem.message }), status),
  })

const isExpected = (problem: Problem): boolean => Option.isSome(pageOf(problem))

export const shown =
  (pages: Pages["Service"]) =>
  <E extends Problem, R>(handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>) =>
    handler.pipe(
      Effect.tapError((problem) => (isExpected(problem) ? Effect.void : Effect.logError(problem))),
      Effect.catch((problem) => Effect.succeed(responseFor(pages, problem))),
    )
