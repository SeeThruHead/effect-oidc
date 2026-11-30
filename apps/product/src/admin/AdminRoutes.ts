import { AccountId, ClientId } from "@effect-oidc/core/Ids"
import { formOf } from "@effect-oidc/http/HttpEndpoints"
import { Pages } from "@effect-oidc/ui-default/Pages"
import * as Problems from "@effect-oidc/ui-default/Problems"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { NotAllowed, Refused } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import { AuditLog } from "../audit/AuditLog.ts"
import { Clients, type NewSecret } from "../clients/Clients.ts"
import { Groups } from "../groups/Groups.ts"
import { LinkMail } from "../mail/LinkMail.ts"
import type { Frame } from "../pages/Layout.ts"
import { Visitors } from "../pages/Visitors.ts"
import { displayName, GroupId } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { Administration } from "./Administration.ts"
import * as AdminPages from "./AdminPages.ts"
import * as Forms from "./Forms.ts"

const personPath = HttpRouter.schemaPathParams(Schema.Struct({ id: AccountId }))

const groupPath = HttpRouter.schemaPathParams(Schema.Struct({ id: GroupId }))

const appPath = HttpRouter.schemaPathParams(Schema.Struct({ id: ClientId }))

const blankWithClaims: Forms.Fields = [["claims", "{}"]]

const newApp: Forms.Fields = [
  ["access", "Everyone"],
  ["pkce", "yes"],
  ["consent", "yes"],
]

const goTo = (path: string) => HttpServerResponse.redirect(path, { status: 303 })

const pathOfApp = (id: ClientId): string => `/admin/apps/${encodeURIComponent(id)}`

const gone = (what: string) => new Refused({ reason: `this ${what} is gone` })

type Attempt = { readonly fields: Forms.Fields; readonly problem: string | undefined }

const untouched = (fields: Forms.Fields): Attempt => ({ fields, problem: undefined })

const statusOf = ({ problem }: Attempt): number => (problem === undefined ? 200 : 400)

const posted = Effect.flatMap(HttpServerRequest.HttpServerRequest, formOf)

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const { appName, issuer } = yield* Settings
    const admin = yield* Administration
    const audit = yield* AuditLog
    const clients = yield* Clients
    const groups = yield* Groups
    const linkMail = yield* LinkMail
    const pages = yield* Pages
    const users = yield* Users
    const visitors = yield* Visitors
    const route = Problems.shown(pages)

    const signedInAdmin = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const { user } = yield* visitors.signedIn(request)
      if (!user.admin) return yield* new NotAllowed()

      return user
    })

    const frame = (current: string): Frame => ({ appName, isAdmin: true, current })

    const by = Effect.map(signedInAdmin, ({ id }) => id)

    const isSignedIn = signedInAdmin.pipe(
      Effect.as(true),
      Effect.catchTag("SignedOut", () => Effect.succeed(false)),
    )

    const forAdmins = <E, R>(handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>) =>
      Effect.flatMap(isSignedIn, (isIn) => (isIn ? handler : Effect.succeed(goTo("/sign-in"))))

    const view = <E extends { readonly _tag: string; readonly message: string }, R>(
      path: HttpRouter.PathInput,
      handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>,
    ) => router.add("GET", path, route(forAdmins(handler)))

    const change = <E extends { readonly _tag: string; readonly message: string }, R>(
      path: HttpRouter.PathInput,
      handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>,
    ) => router.add("POST", path, route(Effect.andThen(visitors.fromOurPages, forAdmins(handler))))

    const showPeople = Effect.fnUntraced(function* (attempt: Attempt) {
      const everyone = yield* users.list
      const all = yield* groups.list

      return Problems.html(
        AdminPages.peoplePage({
          frame: frame("/admin/people"),
          ...attempt,
          people: everyone,
          groups: all,
        }),
        statusOf(attempt),
      )
    })

    const addPerson = Effect.gen(function* () {
      const account = yield* by
      const fields = yield* posted
      const adding = Forms.profileFrom(fields).pipe(
        Effect.flatMap((profile) => admin.createPerson(account, profile)),
        Effect.map(({ id }) => goTo(`/admin/people/${encodeURIComponent(id)}`)),
      )

      return yield* Effect.catchTag(adding, "Refused", ({ reason }) =>
        showPeople({ fields, problem: reason }),
      )
    })

    const showPerson = Effect.fnUntraced(function* (id: AccountId, attempt?: Attempt) {
      const user = yield* admin.person(id)
      const all = yield* groups.list
      const claims = yield* admin.previewClaims(id)
      const shown = attempt ?? untouched(Forms.profileFields(user))

      return Problems.html(
        AdminPages.personPage({
          frame: frame("/admin/people"),
          ...shown,
          user,
          groups: all,
          claims,
          canMail: linkMail.isOn && user.email !== undefined,
        }),
        statusOf(shown),
      )
    })

    const savePerson = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* personPath
      const fields = yield* posted
      const saving = Forms.profileFrom(fields).pipe(
        Effect.flatMap((profile) => admin.updatePerson(account, id, profile)),
        Effect.as(goTo(`/admin/people/${encodeURIComponent(id)}`)),
      )

      return yield* Effect.catchTag(saving, "Refused", ({ reason }) =>
        showPerson(id, { fields, problem: reason }),
      )
    })

    const invitePerson = Effect.gen(function* () {
      const { id } = yield* personPath
      const url = yield* admin.invite(id)

      return Problems.html(
        AdminPages.shownOncePage(frame("/admin/people"), {
          title: "Sign-in link",
          explanation: "Anyone with this link can sign in as this person, once, for two days.",
          value: Redacted.value(url),
          back: `/admin/people/${encodeURIComponent(id)}`,
        }),
        200,
      )
    })

    const mailPerson = Effect.gen(function* () {
      const { id } = yield* personPath
      yield* admin.mailInvite(id)

      return goTo(`/admin/people/${encodeURIComponent(id)}`)
    })

    const signOutPerson = Effect.gen(function* () {
      const { id } = yield* personPath
      yield* admin.signOut(id)

      return goTo(`/admin/people/${encodeURIComponent(id)}`)
    })

    const removePerson = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* personPath
      yield* admin.removePerson(account, id)

      return goTo("/admin/people")
    })

    const showGroups = Effect.fnUntraced(function* (attempt: Attempt) {
      const all = yield* groups.list

      return Problems.html(
        AdminPages.groupsPage({ frame: frame("/admin/groups"), ...attempt, groups: all }),
        statusOf(attempt),
      )
    })

    const addGroup = Effect.gen(function* () {
      const account = yield* by
      const fields = yield* posted
      const adding = Forms.groupFrom(fields).pipe(
        Effect.flatMap(({ claims, name }) => admin.createGroup(account, name, claims)),
        Effect.as(goTo("/admin/groups")),
      )

      return yield* Effect.catchTag(adding, "Refused", ({ reason }) =>
        showGroups({ fields, problem: reason }),
      )
    })

    const showGroup = Effect.fnUntraced(function* (id: GroupId, attempt?: Attempt) {
      const all = yield* groups.list
      const everyone = yield* users.list
      const group = all.find((each) => each.id === id)
      if (group === undefined) return yield* gone("group")
      const shown = attempt ?? untouched(Forms.groupFields(group))

      return Problems.html(
        AdminPages.groupPage({
          frame: frame("/admin/groups"),
          ...shown,
          group,
          members: everyone.filter((user) => user.groups.includes(id)),
        }),
        statusOf(shown),
      )
    })

    const saveGroup = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* groupPath
      const fields = yield* posted
      const saving = Forms.groupFrom(fields).pipe(
        Effect.flatMap((details) => admin.updateGroup(account, { id, ...details })),
        Effect.as(goTo(`/admin/groups/${id}`)),
      )

      return yield* Effect.catchTag(saving, "Refused", ({ reason }) =>
        showGroup(id, { fields, problem: reason }),
      )
    })

    const removeGroup = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* groupPath
      yield* admin.removeGroup(account, id)

      return goTo("/admin/groups")
    })

    const showApps = Effect.fnUntraced(function* (attempt: Attempt) {
      const apps = yield* clients.list
      const all = yield* groups.list

      return Problems.html(
        AdminPages.appsPage({ frame: frame("/admin/apps"), ...attempt, apps, groups: all }),
        statusOf(attempt),
      )
    })

    const showSecret = ({ secret, view: made }: NewSecret) =>
      Option.match(secret, {
        onNone: () => goTo(pathOfApp(made.id)),
        onSome: (value) =>
          Problems.html(
            AdminPages.shownOncePage(frame("/admin/apps"), {
              title: `Secret for ${made.settings.name}`,
              explanation: "Copy it now. It is not shown again.",
              value: Redacted.value(value),
              back: pathOfApp(made.id),
            }),
            200,
          ),
      })

    const addApp = Effect.gen(function* () {
      const account = yield* by
      const fields = yield* posted
      const adding = Forms.settingsFrom(fields).pipe(
        Effect.flatMap((settings) => admin.createClient(account, settings)),
        Effect.map(showSecret),
      )

      return yield* Effect.catchTag(adding, "Refused", ({ reason }) =>
        showApps({ fields, problem: reason }),
      )
    })

    const showApp = Effect.fnUntraced(function* (id: ClientId, attempt?: Attempt) {
      const apps = yield* clients.list
      const all = yield* groups.list
      const app = apps.find((each) => each.id === id)
      if (app === undefined) return yield* gone("app")
      const shown = attempt ?? untouched(Forms.settingsFields(app.settings))

      return Problems.html(
        AdminPages.appPage({ frame: frame("/admin/apps"), ...shown, app, groups: all, issuer }),
        statusOf(shown),
      )
    })

    const saveApp = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* appPath
      const fields = yield* posted
      const saving = Forms.settingsFrom(fields).pipe(
        Effect.flatMap((settings) => admin.updateClient(account, id, settings)),
        Effect.as(goTo(pathOfApp(id))),
      )

      return yield* Effect.catchTag(saving, "Refused", ({ reason }) =>
        showApp(id, { fields, problem: reason }),
      )
    })

    const renewSecret = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* appPath
      const made = yield* admin.newSecret(account, id)

      return showSecret(made)
    })

    const dropOldSecrets = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* appPath
      yield* admin.dropOldSecrets(account, id)

      return goTo(pathOfApp(id))
    })

    const removeApp = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* appPath
      yield* admin.removeClient(account, id)

      return goTo("/admin/apps")
    })

    const showAudit = Effect.gen(function* () {
      const entries = yield* audit.all
      const everyone = yield* users.list
      const nameOf = (id: AccountId): string => {
        const user = everyone.find((each) => each.id === id)

        return user === undefined ? id : displayName(user)
      }

      return Problems.html(
        AdminPages.auditPage({ frame: frame("/admin/audit"), entries, nameOf }),
        200,
      )
    })

    yield* view("/admin", Effect.succeed(goTo("/admin/people")))
    yield* view("/admin/people", showPeople(untouched(blankWithClaims)))
    yield* change("/admin/people", addPerson)
    yield* view(
      "/admin/people/:id",
      Effect.flatMap(personPath, ({ id }) => showPerson(id)),
    )
    yield* change("/admin/people/:id", savePerson)
    yield* change("/admin/people/:id/link", invitePerson)
    yield* change("/admin/people/:id/mail", mailPerson)
    yield* change("/admin/people/:id/sign-out", signOutPerson)
    yield* change("/admin/people/:id/remove", removePerson)
    yield* view("/admin/groups", showGroups(untouched(blankWithClaims)))
    yield* change("/admin/groups", addGroup)
    yield* view(
      "/admin/groups/:id",
      Effect.flatMap(groupPath, ({ id }) => showGroup(id)),
    )
    yield* change("/admin/groups/:id", saveGroup)
    yield* change("/admin/groups/:id/remove", removeGroup)
    yield* view("/admin/apps", showApps(untouched(newApp)))
    yield* change("/admin/apps", addApp)
    yield* view(
      "/admin/apps/:id",
      Effect.flatMap(appPath, ({ id }) => showApp(id)),
    )
    yield* change("/admin/apps/:id", saveApp)
    yield* change("/admin/apps/:id/secret", renewSecret)
    yield* change("/admin/apps/:id/drop-old", dropOldSecrets)
    yield* change("/admin/apps/:id/remove", removeApp)
    yield* view("/admin/audit", showAudit)
  }),
)
