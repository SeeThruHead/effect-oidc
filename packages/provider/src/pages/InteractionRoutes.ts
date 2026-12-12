import { InteractionId, Scope } from "../identifier/Ids.ts"
import { Interactions, type Shown, type Visit } from "../interaction/Interactions.ts"
import { againOf, isAccount, isConsent } from "../interaction/Interaction.ts"
import { browserOf, formOf, respond } from "../http/HttpEndpoints.ts"
import { formsTo, type PagePolicy } from "../http/Replies.ts"
import { addressOf } from "../http/ClientAddress.ts"
import { HttpOptions, type CertificateHeader, type TrustedProxies } from "../http/HttpOptions.ts"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { HttpRouter, HttpServerRequest } from "effect/http"
import { Authenticator } from "./Authenticator.ts"
import { Pages } from "./Pages.ts"
import * as Problems from "./Problems.ts"

const decodePath = HttpRouter.schemaPathParams(Schema.Struct({ id: InteractionId }))

const decodeSignIn = Schema.decodeUnknownEffect(
  Schema.Struct({ username: Schema.String, password: Schema.String }),
)

const isScope = Schema.is(Scope)

const pathTo = (id: InteractionId, step: string): string => `/interaction/${id}${step}`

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

const secret = { redactedParams: ["id"] }

const localesOf = ({ request }: Shown): ReadonlyArray<string> =>
  (request.uiLocales ?? "").split(" ").filter((tag) => tag !== "")

const form = Effect.flatMap(HttpServerRequest.HttpServerRequest, formOf)

export type FrontEnd = { readonly frontEnd?: string }

export const layerOptions = (
  settings: { readonly stateCookie: boolean } & CertificateHeader & TrustedProxies & FrontEnd,
) =>
  Layer.effect(
    HttpOptions,
    Effect.map(Pages, (pages) =>
      HttpOptions.of({
        ...settings,
        interactionUrl: (id) =>
          settings.frontEnd === undefined
            ? pathTo(id, "")
            : `${settings.frontEnd}#interaction=${id}`,
        logoutUrl: (id) => `/logout/${id}`,
        loggedOutPage: pages.loggedOut,
        errorPage: pages.error,
      }),
    ),
  )

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const interactions = yield* Interactions
    const authenticator = yield* Authenticator
    const pages = yield* Pages
    const options = yield* HttpOptions

    const signInPage = (visit: Visit, shown: Shown, problem: string | undefined): string =>
      pages.signIn({
        client: shown.client,
        action: pathTo(visit.interaction, "/sign-in"),
        cancel: pathTo(visit.interaction, "/deny"),
        loginHint: shown.request.loginHint ?? "",
        again: againOf(shown.question),
        keep: isAccount(shown.question)
          ? { account: shown.question.current, action: pathTo(visit.interaction, "/keep") }
          : undefined,
        problem,
        locales: localesOf(shown),
      })

    const questionPage = (visit: Visit, shown: Shown): string => {
      if (!isConsent(shown.question)) return signInPage(visit, shown, undefined)

      return pages.consent({
        client: shown.client,
        account: shown.question.account,
        scopes: shown.request.scopes,
        details: shown.details,
        action: pathTo(visit.interaction, "/consent"),
        cancel: pathTo(visit.interaction, "/deny"),
        locales: localesOf(shown),
      })
    }

    const policyFor = ({ request }: Shown): PagePolicy => ({
      ...pages.policy,
      forms: formsTo(request.target.redirectUri),
    })

    const route = Problems.shown(pages)

    const ask = Effect.gen(function* () {
      const visit = yield* visitOf
      const current = yield* interactions.show(visit)

      return Problems.html(questionPage(visit, current), 200, policyFor(current))
    })

    const signIn = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const visit = yield* visitOf
      const current = yield* interactions.show(visit)
      const credentials = yield* Effect.flatMap(form, (pairs) =>
        decodeSignIn(Object.fromEntries(pairs)),
      )
      const verified = yield* authenticator.check({
        username: credentials.username,
        password: Redacted.make(credentials.password),
        address: addressOf(request, options.trustedProxies),
      })
      if (Option.isNone(verified))
        return Problems.html(
          signInPage(visit, current, "That username or password is not right."),
          401,
          policyFor(current),
        )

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

    yield* router.add("GET", "/interaction/:id", route(ask), secret)
    yield* router.add("POST", "/interaction/:id/sign-in", route(signIn), secret)
    yield* router.add("POST", "/interaction/:id/keep", route(keep), secret)
    yield* router.add("POST", "/interaction/:id/consent", route(consent), secret)
    yield* router.add("POST", "/interaction/:id/deny", route(deny), secret)
  }),
)
