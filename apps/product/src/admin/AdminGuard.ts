import { Pages } from "@effect-oidc/provider/pages/Pages"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { Effect } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { NotAllowed } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import type { Frame } from "../pages/Layout.ts"
import { Visitors } from "../pages/Visitors.ts"

type Failure = { readonly _tag: string; readonly message: string }

type Handler<E, R> = Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>

const toSignIn = HttpServerResponse.redirect("/sign-in", { status: 303 })

export const makeAdminGuard = Effect.gen(function* () {
  const router = yield* HttpRouter.HttpRouter
  const { appName, branding } = yield* Settings
  const pages = yield* Pages
  const visitors = yield* Visitors
  const route = Problems.shown(pages)

  const signedInAdmin = Effect.gen(function* () {
    const request = yield* HttpServerRequest.HttpServerRequest
    const { user } = yield* visitors.signedIn(request)
    if (!user.admin) return yield* new NotAllowed()

    return user
  })

  const isSignedIn = signedInAdmin.pipe(
    Effect.as(true),
    Effect.catchTag("SignedOut", () => Effect.succeed(false)),
  )

  const forAdmins = <E, R>(handler: Handler<E, R>) =>
    Effect.flatMap(isSignedIn, (isIn) => (isIn ? handler : Effect.succeed(toSignIn)))

  return {
    by: Effect.map(signedInAdmin, ({ id }) => id),
    frame: (current: string): Frame => ({
      appName,
      theme: branding.theme,
      isAdmin: true,
      current,
    }),
    view: <E extends Failure, R>(path: HttpRouter.PathInput, handler: Handler<E, R>) =>
      router.add("GET", path, route(forAdmins(handler))),
    change: <E extends Failure, R>(path: HttpRouter.PathInput, handler: Handler<E, R>) =>
      router.add("POST", path, route(Effect.andThen(visitors.fromOurPages, forAdmins(handler)))),
  }
})
