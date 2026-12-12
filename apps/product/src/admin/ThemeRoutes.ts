import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import type { Pages } from "@effect-oidc/provider/pages/Pages"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import type { Theme } from "@effect-oidc/provider/pages/Theme"
import { Effect, Layer, Option, Record, Schema } from "effect"
import { HttpRouter, HttpServerRequest } from "effect/http"
import { Settings } from "../app/Settings.ts"
import * as Layout from "../pages/Layout.ts"
import { pagesFor, policy } from "../pages/ProductPages.ts"
import { makeAdminGuard } from "./AdminGuard.ts"

const STATES = [
  "sign-in",
  "sign-in-again",
  "consent",
  "device",
  "device-done",
  "approval-done",
  "sign-out",
  "signed-out",
  "error",
] as const

type State = (typeof STATES)[number]

const decodeState = HttpRouter.schemaPathParams(Schema.Struct({ state: Schema.Literals(STATES) }))

const sampleFor = (name: string) =>
  Client.make({
    id: ClientId.make("preview"),
    name,
    application: "Web",
    authentication: Authentication.cases.Public.make({}),
    redirectUris: [],
    grantTypes: ["authorization_code"],
    responseTypes: ["code"],
    scopes: [],
    consent: "Required",
    pkce: "Required",
    idTokenAlgorithm: "ES256",
    metadata: {},
  })

const signIn = (name: string, again: string | undefined) => ({
  client: sampleFor(name),
  action: "#",
  cancel: "#",
  loginHint: "",
  again,
  keep: again === undefined ? undefined : { account: again, action: "#" },
  problem: again === undefined ? undefined : "That did not match.",
})

export const shown = (pages: Pages["Service"], state: State, name: string): string => {
  if (state === "sign-in") return pages.signIn(signIn(name, undefined))
  if (state === "sign-in-again") return pages.signIn(signIn(name, "ada"))
  if (state === "consent")
    return pages.consent({
      client: sampleFor(name),
      account: "ada",
      scopes: ["openid", "email"].map((scope) => Scope.make(scope)),
      details: ["Pay 5"],
      action: "#",
      cancel: "#",
    })
  if (state === "device") return pages.device({ action: "#", code: "", problem: "" })
  if (state === "device-done") return pages.deviceDone("allowed")
  if (state === "approval-done") return pages.approvalDone("denied")
  if (state === "sign-out") return pages.logout({ action: "#" })
  if (state === "signed-out") return pages.loggedOut({ frames: [], next: undefined })

  return pages.error({ code: "example", description: "This is how a problem looks." })
}

const previewLinks = (app: string | undefined): string =>
  STATES.map((state) =>
    Layout.link(
      `/admin/theme/${state}${app === undefined ? "" : `?app=${encodeURIComponent(app)}`}`,
      state,
    ),
  ).join(" · ")

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { branding, passwords } = yield* Settings
    const { frame, view } = yield* makeAdminGuard
    const themeFor = (app: string | undefined): Theme =>
      Option.getOrElse(
        Option.flatMap(Option.fromUndefinedOr(app), (id) => Record.get(branding.apps, id)),
        () => branding.theme,
      )

    const overview = Effect.succeed(
      Problems.html(
        Layout.layout(
          frame("/admin/theme"),
          "Theme",
          [
            Layout.section("Every app", `<p>${previewLinks(undefined)}</p>`),
            ...Object.keys(branding.apps).map((app) =>
              Layout.section(app, `<p>${previewLinks(app)}</p>`),
            ),
          ].join(""),
        ),
        200,
      ),
    )

    const preview = Effect.gen(function* () {
      const { state } = yield* decodeState
      const request = yield* HttpServerRequest.HttpServerRequest
      const app = new URL(request.url, "http://x").searchParams.get("app") ?? undefined
      const pages = pagesFor(themeFor(app), passwords)

      return Problems.html(shown(pages, state, app ?? "An app"), 200, policy)
    })

    yield* view("/admin/theme", overview)
    yield* view("/admin/theme/:state", preview)
  }),
)
