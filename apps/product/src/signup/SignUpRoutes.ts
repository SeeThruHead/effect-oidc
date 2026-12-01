import { escape } from "@effect-oidc/provider/http/Html"
import { formOf } from "@effect-oidc/provider/http/HttpEndpoints"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { render, sheet, type Sheet } from "@effect-oidc/provider/pages/Shell"
import { DateTime, Effect, Layer, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { makeAdminGuard } from "../admin/AdminGuard.ts"
import { shownOncePage } from "../admin/AdminPages.ts"
import * as Forms from "../admin/Forms.ts"
import { Refused } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import { Groups, type Group } from "../groups/Groups.ts"
import { LinkToken } from "../links/OneTimeLinks.ts"
import * as Layout from "../pages/Layout.ts"
import { makeStartOwnSession } from "../pages/SignInSteps.ts"
import { Visitors } from "../pages/Visitors.ts"
import { Newcomer, SignUpLinkId, SignUpOffer, SignUps, type SignUpLink } from "./SignUps.ts"

const ADMIN_PATH = "/admin/sign-ups"

const OPEN_PATH = "/sign-up"

const USED_SIGN_UP = ["otp"]

const tokenPath = HttpRouter.schemaPathParams(Schema.Struct({ token: LinkToken }))

const linkPath = HttpRouter.schemaPathParams(Schema.Struct({ id: SignUpLinkId }))

const decodeNewcomer = Schema.decodeUnknownEffect(Newcomer)

const decodeOffer = Schema.decodeUnknownEffect(
  Schema.Struct({
    uses: Schema.FiniteFromString,
    days: Schema.FiniteFromString,
    groups: SignUpOffer.fields.groups,
  }).pipe(Schema.decodeTo(SignUpOffer)),
)

const posted = Effect.flatMap(HttpServerRequest.HttpServerRequest, formOf)

const newcomerFrom = (fields: Forms.Fields) =>
  decodeNewcomer({
    username: Forms.valueOf(fields, "username").trim(),
    firstName: Forms.valueOf(fields, "firstName").trim(),
    lastName: Forms.valueOf(fields, "lastName").trim(),
  }).pipe(
    Effect.mapError(
      () =>
        new Refused({
          reason: "a username has lower case letters, digits, dots and dashes",
        }),
    ),
  )

const offerFrom = (fields: Forms.Fields) =>
  decodeOffer({
    uses: Forms.valueOf(fields, "uses"),
    days: Forms.valueOf(fields, "days"),
    groups: Forms.valuesOf(fields, "groups"),
  }).pipe(
    Effect.mapError(() => new Refused({ reason: "a link works 1 to 100 times, for 1 to 90 days" })),
  )

const signUpSheet = (
  action: string,
  appName: string,
  fields: Forms.Fields,
  problem: string | undefined,
): Sheet =>
  sheet(
    "Sign up",
    `<h1>Sign up to ${escape(appName)}</h1><p>Add a passkey on the next page, so you can come back.</p><form method="post" action="${escape(action)}">${Layout.input(fields, "username", "Username", "required")}${Layout.input(fields, "firstName", "First name", 'maxlength="100"')}${Layout.input(fields, "lastName", "Last name", 'maxlength="100"')}<p role="alert">${escape(problem ?? "")}</p><button class="main" id="sign-up">Sign up</button></form>`,
  )

const namesIn = (groups: ReadonlyArray<Group>, link: SignUpLink): string =>
  groups
    .filter(({ id }) => link.groups.includes(id))
    .map(({ name }) => name)
    .join(", ")

const linkRow =
  (groups: ReadonlyArray<Group>) =>
  (link: SignUpLink): ReadonlyArray<string> => [
    String(link.usesLeft),
    DateTime.formatIsoDateUtc(link.expiresAt),
    escape(namesIn(groups, link)),
    Layout.action(`${ADMIN_PATH}/${link.id}/withdraw`, "Withdraw", "danger"),
  ]

const usualOffer: Forms.Fields = [
  ["uses", "1"],
  ["days", "7"],
]

const signUpsPage = (view: {
  readonly frame: Layout.Frame
  readonly links: ReadonlyArray<SignUpLink>
  readonly groups: ReadonlyArray<Group>
  readonly fields: Forms.Fields
  readonly problem: string | undefined
}): string =>
  Layout.layout(
    view.frame,
    "Sign-up links",
    Layout.section(
      "Links that still work",
      Layout.table(
        ["Uses left", "Until", "Groups", ""],
        view.links.map(linkRow(view.groups)),
        "None.",
      ),
    ) +
      Layout.section(
        "Make a link",
        Layout.form({
          action: ADMIN_PATH,
          submit: "Make a link",
          problem: view.problem,
          body:
            Layout.input(view.fields, "uses", "How many people may use it", 'type="number"') +
            Layout.input(view.fields, "days", "For how many days", 'type="number"') +
            Layout.choices({
              kind: "checkbox",
              fields: view.fields,
              name: "groups",
              legend: "Groups they join",
              among: view.groups.map(({ id, name }) => ({ value: id, text: name })),
            }),
        }),
      ),
  )

const secret = { redactedParams: ["token"] }

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const { appName, branding, issuer } = yield* Settings
    const groups = yield* Groups
    const guard = yield* makeAdminGuard
    const pages = yield* Pages
    const signUps = yield* SignUps
    const startOwnSession = yield* makeStartOwnSession
    const visitors = yield* Visitors
    const frame = guard.frame(ADMIN_PATH)
    const onSheet = render(branding.theme)
    const route = Problems.shown(pages)

    const showSignUp = (action: string, fields: Forms.Fields = [], problem?: string) =>
      Problems.html(
        onSheet(signUpSheet(action, appName, fields, problem)),
        problem === undefined ? 200 : 400,
      )

    const signUpWith = Effect.fnUntraced(function* (
      action: string,
      add: (newcomer: Newcomer) => ReturnType<typeof signUps.openly>,
    ) {
      yield* visitors.fromOurPages
      const fields = yield* posted
      const adding = newcomerFrom(fields).pipe(
        Effect.flatMap(add),
        Effect.flatMap(({ id }) => startOwnSession({ account: id, amr: USED_SIGN_UP })),
      )

      return yield* Effect.catchTag(adding, "Refused", ({ reason }) =>
        Effect.succeed(showSignUp(action, fields, reason)),
      )
    })

    const seen = Effect.map(HttpServerRequest.HttpServerRequest, visitors.seen)

    const byLink = Effect.gen(function* () {
      const { token } = yield* tokenPath
      const from = yield* seen

      return yield* signUpWith(`${OPEN_PATH}/${token}`, (newcomer) =>
        signUps.byLink(token, newcomer, from),
      )
    })

    const openly = Effect.flatMap(seen, (from) =>
      signUpWith(OPEN_PATH, (newcomer) => signUps.openly(newcomer, from)),
    )

    const showAdmin = Effect.fnUntraced(function* (
      fields: Forms.Fields,
      problem: string | undefined,
    ) {
      const links = yield* signUps.links
      const all = yield* groups.list

      return Problems.html(
        signUpsPage({ frame, links, groups: all, fields, problem }),
        problem === undefined ? 200 : 400,
      )
    })

    const offer = Effect.gen(function* () {
      const by = yield* guard.by
      const fields = yield* posted
      const offering = offerFrom(fields).pipe(
        Effect.flatMap((wanted) => signUps.offer(by, wanted)),
        Effect.map((token) =>
          Problems.html(
            shownOncePage(frame, {
              title: "Sign-up link",
              explanation: "Anyone with this link can sign up. It is not shown again.",
              value: `${issuer}${OPEN_PATH}/${token}`,
              back: ADMIN_PATH,
            }),
            200,
          ),
        ),
      )

      return yield* Effect.catchTag(offering, "Refused", ({ reason }) => showAdmin(fields, reason))
    })

    const withdraw = Effect.gen(function* () {
      const by = yield* guard.by
      const { id } = yield* linkPath
      yield* signUps.withdraw(by, id)

      return HttpServerResponse.redirect(ADMIN_PATH, { status: 303 })
    })

    const showOpen = signUps.isOpen
      ? Effect.succeed(showSignUp(OPEN_PATH))
      : Effect.suspend(() => new Refused({ reason: "ask for a sign-up link" }))

    yield* router.add("GET", "/sign-up", route(showOpen))
    yield* router.add("POST", "/sign-up", route(openly))
    yield* router.add(
      "GET",
      "/sign-up/:token",
      route(Effect.map(tokenPath, ({ token }) => showSignUp(`${OPEN_PATH}/${token}`))),
      secret,
    )
    yield* router.add("POST", "/sign-up/:token", route(byLink), secret)
    yield* guard.view(ADMIN_PATH, showAdmin(usualOffer, undefined))
    yield* guard.change(ADMIN_PATH, offer)
    yield* guard.change("/admin/sign-ups/:id/withdraw", withdraw)
  }),
)
