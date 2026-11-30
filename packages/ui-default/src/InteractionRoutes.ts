import { InteractionId, Scope } from "@effect-oidc/core/Ids"
import { Interactions, type Shown, type Visit } from "@effect-oidc/core/Interactions"
import { browserOf, formOf, respond, type Options } from "@effect-oidc/http/HttpEndpoints"
import { pageHeaders } from "@effect-oidc/http/Replies"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { Authenticator } from "./Authenticator.ts"
import { Pages } from "./Pages.ts"

const decodePath = HttpRouter.schemaPathParams(Schema.Struct({ id: InteractionId }))

const decodeSignIn = Schema.decodeUnknownEffect(
  Schema.Struct({ username: Schema.String, password: Schema.String }),
)

const isScope = Schema.is(Scope)

const pathTo = (id: InteractionId, step: string): string => `/interaction/${id}${step}`

const html = (text: string, status: number) =>
  HttpServerResponse.text(text, {
    status,
    contentType: "text/html; charset=utf-8",
    headers: pageHeaders("'none'"),
  })

const visitOf = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  const { id } = yield* decodePath
  const { browser, session } = browserOf(request)
  const visit: Visit = {
    interaction: id,
    browser: Option.fromUndefinedOr(browser),
    session: Option.fromUndefinedOr(session),
  }

  return visit
})

const form = Effect.flatMap(HttpServerRequest.HttpServerRequest, formOf)

export const optionsFrom = (pages: Pages["Service"]): Options => ({
  interactionUrl: (id) => pathTo(id, ""),
  errorPage: pages.error,
})

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const interactions = yield* Interactions
    const authenticator = yield* Authenticator
    const pages = yield* Pages
    const options = optionsFrom(pages)

    const signInPage = (visit: Visit, shown: Shown, problem: string | undefined): string =>
      pages.signIn({
        client: shown.client,
        action: pathTo(visit.interaction, "/sign-in"),
        cancel: pathTo(visit.interaction, "/deny"),
        loginHint: shown.request.loginHint ?? "",
        keep:
          shown.question._tag === "Account"
            ? { account: shown.question.current, action: pathTo(visit.interaction, "/keep") }
            : undefined,
        problem,
      })

    const questionPage = (visit: Visit, shown: Shown): string => {
      if (shown.question._tag !== "Consent") return signInPage(visit, shown, undefined)

      return pages.consent({
        client: shown.client,
        account: shown.question.account,
        scopes: shown.request.scopes,
        action: pathTo(visit.interaction, "/consent"),
        cancel: pathTo(visit.interaction, "/deny"),
      })
    }

    const gone = (error: { readonly _tag: string; readonly message: string }) =>
      error._tag === "InteractionGone"
        ? html(pages.error({ code: "interaction_gone", description: error.message }), 410)
        : html(pages.error({ code: "server_error", description: "try again in a moment" }), 500)

    const route = <E extends { readonly _tag: string; readonly message: string }, R>(
      handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>,
    ) =>
      handler.pipe(
        Effect.tapError((error) =>
          error._tag === "InteractionGone" ? Effect.void : Effect.logError(error),
        ),
        Effect.catch((error) => Effect.succeed(gone(error))),
      )

    const ask = Effect.gen(function* () {
      const visit = yield* visitOf
      const shown = yield* interactions.show(visit)

      return html(questionPage(visit, shown), 200)
    })

    const signIn = Effect.gen(function* () {
      const visit = yield* visitOf
      const shown = yield* interactions.show(visit)
      const credentials = yield* Effect.flatMap(form, (pairs) =>
        decodeSignIn(Object.fromEntries(pairs)),
      )
      const verified = yield* authenticator.check({
        username: credentials.username,
        password: Redacted.make(credentials.password),
      })
      if (Option.isNone(verified))
        return html(signInPage(visit, shown, "That username or password is not right."), 401)

      const answer = yield* interactions.signIn(visit, verified.value)

      return respond(answer, options)
    })

    const keep = Effect.gen(function* () {
      const visit = yield* visitOf
      const answer = yield* interactions.keepAccount(visit)

      return respond(answer, options)
    })

    const consent = Effect.gen(function* () {
      const visit = yield* visitOf
      const pairs = yield* form
      const accepted = pairs.map(([, value]) => value).filter(isScope)
      const answer = yield* interactions.consent(visit, accepted)

      return respond(answer, options)
    })

    const deny = Effect.gen(function* () {
      const visit = yield* visitOf
      const answer = yield* interactions.deny(visit)

      return respond(answer, options)
    })

    yield* router.add("GET", "/interaction/:id", route(ask))
    yield* router.add("POST", "/interaction/:id/sign-in", route(signIn))
    yield* router.add("POST", "/interaction/:id/keep", route(keep))
    yield* router.add("POST", "/interaction/:id/consent", route(consent))
    yield* router.add("POST", "/interaction/:id/deny", route(deny))
  }),
)
