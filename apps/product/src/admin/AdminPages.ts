import { escape } from "@effect-oidc/provider/http/Html"
import type { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { DateTime, type Schema } from "effect"
import type { Api } from "../apis/Apis.ts"
import type { AuditEntry, AuditEvent } from "../audit/AuditLog.ts"
import type { Whereabouts } from "../audit/Whereabouts.ts"
import type { ClientView } from "../clients/Clients.ts"
import type { Group } from "../groups/Groups.ts"
import * as Layout from "../pages/Layout.ts"
import { displayName, type User } from "../users/User.ts"
import { encodeClaims, type Fields } from "./Forms.ts"

type Shown = {
  readonly frame: Layout.Frame
  readonly problem: string | undefined
  readonly fields: Fields
}

const personPath = ({ id }: User): string => `/admin/people/${encodeURIComponent(id)}`

const choicesOf = (groups: ReadonlyArray<Group>): ReadonlyArray<Layout.Choice> =>
  groups.map(({ id, name }) => ({ value: id, text: name }))

const standing = ({ admin, disabled }: User): string =>
  [...(admin ? ["admin"] : []), ...(disabled ? ["disabled"] : [])].join(", ")

const personFields = (fields: Fields, groups: ReadonlyArray<Group>): string =>
  [
    Layout.input(fields, "username", "Username", "required"),
    Layout.input(fields, "email", "Email", 'type="email"'),
    Layout.checkbox(fields, "emailVerified", "Email is verified"),
    Layout.input(fields, "firstName", "First name"),
    Layout.input(fields, "lastName", "Last name"),
    Layout.choices({
      kind: "checkbox",
      fields,
      name: "groups",
      legend: "Groups",
      among: choicesOf(groups),
    }),
    Layout.lines(fields, "claims", "Extra claims, as JSON"),
    Layout.checkbox(fields, "admin", "Admin"),
    Layout.checkbox(fields, "disabled", "Disabled"),
  ].join("")

export const peoplePage = (
  view: Shown & { readonly people: ReadonlyArray<User>; readonly groups: ReadonlyArray<Group> },
): string =>
  Layout.layout(
    view.frame,
    "People",
    Layout.section(
      "Everyone",
      Layout.table(
        ["Name", "Username", "Email", ""],
        view.people.map((user) => [
          Layout.link(personPath(user), displayName(user)),
          escape(user.username),
          escape(user.email ?? ""),
          standing(user),
        ]),
        "Nobody yet.",
      ),
    ) +
      Layout.section(
        "Add a person",
        Layout.form({
          action: "/admin/people",
          submit: "Add",
          problem: view.problem,
          body: personFields(view.fields, view.groups),
        }),
      ),
  )

export const personPage = (
  view: Shown & {
    readonly user: User
    readonly groups: ReadonlyArray<Group>
    readonly claims: Schema.JsonObject
    readonly canMail: boolean
  },
): string => {
  const path = personPath(view.user)
  const mail = view.canMail
    ? `${Layout.action(`${path}/mail`, "Email a sign-in link")}${Layout.action(`${path}/test-mail`, "Send a test mail")}`
    : ""

  return Layout.layout(
    view.frame,
    displayName(view.user),
    Layout.section(
      "Details",
      Layout.form({
        action: path,
        submit: "Save",
        problem: view.problem,
        body: personFields(view.fields, view.groups),
      }),
    ) +
      Layout.section("What apps are told", `<pre>${escape(encodeClaims(view.claims))}</pre>`) +
      Layout.section(
        "Actions",
        `<div class="actions">${Layout.action(`${path}/link`, "Make a sign-in link")}${mail}${Layout.action(`${path}/sign-out`, "Sign out everywhere")}${Layout.action(`${path}/remove`, "Remove this person", "danger")}</div>`,
      ),
  )
}

export const shownOncePage = (
  frame: Layout.Frame,
  view: {
    readonly title: string
    readonly explanation: string
    readonly value: string
    readonly back: string
  },
): string =>
  Layout.layout(
    frame,
    view.title,
    `<section><p>${escape(view.explanation)}</p><output>${escape(view.value)}</output><p></p>${Layout.link(view.back, "Done")}</section>`,
  )

const groupFieldsOf = (fields: Fields): string =>
  Layout.input(fields, "name", "Name", "required") +
  Layout.lines(fields, "claims", "Extra claims for its members, as JSON")

export const groupsPage = (view: Shown & { readonly groups: ReadonlyArray<Group> }): string =>
  Layout.layout(
    view.frame,
    "Groups",
    Layout.section(
      "All groups",
      Layout.table(
        ["Name"],
        view.groups.map(({ id, name }) => [Layout.link(`/admin/groups/${id}`, name)]),
        "No groups yet.",
      ),
    ) +
      Layout.section(
        "Add a group",
        Layout.form({
          action: "/admin/groups",
          submit: "Add",
          problem: view.problem,
          body: groupFieldsOf(view.fields),
        }),
      ),
  )

export const groupPage = (
  view: Shown & { readonly group: Group; readonly members: ReadonlyArray<User> },
): string => {
  const path = `/admin/groups/${view.group.id}`

  return Layout.layout(
    view.frame,
    view.group.name,
    Layout.section(
      "Details",
      Layout.form({
        action: path,
        submit: "Save",
        problem: view.problem,
        body: groupFieldsOf(view.fields),
      }),
    ) +
      Layout.section(
        "Members",
        Layout.table(
          ["Name", "Username"],
          view.members.map((user) => [
            Layout.link(personPath(user), displayName(user)),
            escape(user.username),
          ]),
          "Nobody is in this group.",
        ),
      ) +
      Layout.section("Actions", Layout.action(`${path}/remove`, "Remove this group", "danger")),
  )
}

const everyoneOrGroups: ReadonlyArray<Layout.Choice> = [
  { value: "Everyone", text: "Everyone" },
  { value: "Groups", text: "Only members of the groups ticked below" },
]

const scopeChoices = (apis: ReadonlyArray<Api>): ReadonlyArray<Layout.Choice> =>
  apis.flatMap(({ name, scopes }) =>
    scopes.map((scope) => ({ value: scope, text: `${scope} (${name})` })),
  )

type Among = { readonly groups: ReadonlyArray<Group>; readonly apis: ReadonlyArray<Api> }

const apiChoices = (fields: Fields, apis: ReadonlyArray<Api>): string =>
  apis.length === 0
    ? ""
    : Layout.choices({
        kind: "checkbox",
        fields,
        name: "apiScopes",
        legend: "APIs it may use",
        among: scopeChoices(apis),
      })

const appFields = (fields: Fields, { apis, groups }: Among): string =>
  [
    Layout.input(fields, "name", "Name", "required"),
    Layout.lines(fields, "redirectUris", "Callback addresses, one per line"),
    Layout.lines(fields, "postLogoutRedirectUris", "Addresses to return to after signing out"),
    Layout.input(fields, "backchannelLogoutUri", "Address to tell about sign-outs", 'type="url"'),
    Layout.input(
      fields,
      "frontchannelLogoutUri",
      "Page to open in the browser at sign-out",
      'type="url"',
    ),
    Layout.input(fields, "launchUri", "Address to open the app at", 'type="url"'),
    Layout.input(fields, "logoUri", "Address of the logo", 'type="url"'),
    Layout.input(fields, "darkLogoUri", "Address of the logo on dark pages", 'type="url"'),
    Layout.input(
      fields,
      "accessMinutes",
      "Access lasts, in minutes (usually 60)",
      'type="number" min="1" max="60"',
    ),
    Layout.input(
      fields,
      "refreshDays",
      "It may renew access for, in days (usually 14)",
      'type="number" min="1" max="14"',
    ),
    Layout.choices({
      kind: "radio",
      fields,
      name: "access",
      legend: "Who may use it",
      among: everyoneOrGroups,
    }),
    Layout.choices({
      kind: "checkbox",
      fields,
      name: "groups",
      legend: "Groups",
      among: choicesOf(groups),
    }),
    apiChoices(fields, apis),
    Layout.checkbox(fields, "machine", "It may use APIs as itself, with nobody signed in"),
    Layout.checkbox(fields, "readableTokens", "Its access tokens can be read by the API (JWT)"),
    Layout.checkbox(fields, "isPublic", "Public: it runs where it cannot keep a secret"),
    Layout.checkbox(fields, "pkce", "Require PKCE"),
    Layout.checkbox(fields, "consent", "Ask people before giving it their details"),
    Layout.checkbox(fields, "devices", "It runs on devices without a browser"),
    Layout.checkbox(fields, "freshSignIn", "Ask people to sign in again every time"),
    Layout.checkbox(fields, "secondFactor", "Require a passkey, or a password with a code"),
    Layout.checkbox(fields, "pushed", "Only accept requests it pushed first"),
    Layout.lines(fields, "federated", "Issuers whose tokens stand in for a secret (JSON)"),
  ].join("")

const accessText = ({ settings }: ClientView): string =>
  settings.access._tag === "Everyone" ? "everyone" : `${settings.access.groups.length} groups`

export const appsPage = (
  view: Shown & Among & { readonly apps: ReadonlyArray<ClientView> },
): string =>
  Layout.layout(
    view.frame,
    "Apps",
    Layout.section(
      "All apps",
      Layout.table(
        ["Name", "Client id", "Open to"],
        view.apps.map((app) => [
          Layout.link(`/admin/apps/${encodeURIComponent(app.id)}`, app.settings.name),
          `<code>${escape(app.id)}</code>`,
          accessText(app),
        ]),
        "No apps yet.",
      ),
    ) +
      Layout.section(
        "Add an app",
        Layout.form({
          action: "/admin/apps",
          submit: "Add",
          problem: view.problem,
          body: appFields(view.fields, view),
        }),
      ),
  )

const secretsText = (count: number): string =>
  count === 1 ? "One secret is in use." : `${count} secrets are in use.`

const secretsSection = (path: string, { secrets, settings }: ClientView): string =>
  settings.isPublic
    ? ""
    : Layout.section(
        "Secrets",
        `<p>${secretsText(secrets)}</p><div class="actions">${Layout.action(`${path}/secret`, "Make a new secret")}${Layout.action(`${path}/drop-old`, "Stop accepting older secrets")}</div>`,
      )

export const appPage = (
  view: Shown & Among & { readonly app: ClientView; readonly issuer: string },
): string => {
  const path = `/admin/apps/${encodeURIComponent(view.app.id)}`

  return Layout.layout(
    view.frame,
    view.app.settings.name,
    Layout.section(
      "Connect it",
      Layout.table(
        ["", ""],
        [
          ["Client id", `<code>${escape(view.app.id)}</code>`],
          ["Issuer", `<code>${escape(view.issuer)}</code>`],
          ["Discovery", `<code>${escape(view.issuer)}/.well-known/openid-configuration</code>`],
        ],
        "",
      ),
    ) +
      Layout.section(
        "Settings",
        Layout.form({
          action: path,
          submit: "Save",
          problem: view.problem,
          body: appFields(view.fields, view),
        }),
      ) +
      secretsSection(path, view.app) +
      Layout.section(
        "Provisioning",
        `<p>${Layout.link(`${path}/provisioning`, "Send people and groups to this app")}</p>`,
      ) +
      Layout.section("Actions", Layout.action(`${path}/remove`, "Remove this app", "danger")),
  )
}

export const eventText = (event: AuditEvent): string => {
  switch (event._tag) {
    case "SignedIn":
      return `signed in with ${event.method}`
    case "SignInFailed":
      return `failed to sign in with ${event.reason}`
    case "AppAuthorized":
      return `signed in to ${event.client}`
    case "AppRefused":
      return `was kept out of ${event.client}`
    case "PasskeyAdded":
      return `added the passkey ${event.name}`
    case "PasskeyRemoved":
      return `removed the passkey ${event.name}`
    case "LinkMade":
      return `was given a ${event.purpose} link`
    case "LinkUsed":
      return `used a ${event.purpose} link`
    case "SignedOutEverywhere":
      return "was signed out everywhere"
    case "AccountChanged":
      return `was changed by ${event.by}`
    case "AccountSynced":
      return "was changed by the directory"
    case "SignedUp":
      return "signed up"
    case "SignUpLinkChanged":
      return "made or withdrew a sign-up link"
    case "KeyRotated":
      return `rotated the ${event.algorithm} signing key`
    case "ApiKeyMade":
      return `made the API key ${event.name}`
    case "ApiKeyRemoved":
      return `removed the API key ${event.name}`
    case "PasswordSet":
      return "set a password"
    case "PasswordRemoved":
      return "removed their password"
    case "CodeSet":
      return "set up one-time codes"
    case "CodeRemoved":
      return "turned one-time codes off"
    case "AppChanged":
      return `changed the app ${event.client}`
    case "GroupChanged":
      return `changed the group ${event.group}`
    case "ApiChanged":
      return `changed the API ${event.api}`
  }
}

export const auditRows = (
  entries: ReadonlyArray<AuditEntry>,
  nameOf: (account: AccountId) => string,
  { placeOf }: Whereabouts,
): ReadonlyArray<ReadonlyArray<string>> =>
  entries.map(({ account, address, at, event }) => [
    escape(DateTime.formatIso(at).slice(0, 16).replace("T", " ")),
    escape(account === undefined ? "somebody" : nameOf(account)),
    escape(eventText(event)),
    placeOf(address),
  ])

export const auditPage = (view: {
  readonly frame: Layout.Frame
  readonly entries: ReadonlyArray<AuditEntry>
  readonly nameOf: (account: AccountId) => string
  readonly whereabouts: Whereabouts
}): string =>
  Layout.layout(
    view.frame,
    "Audit log",
    Layout.section(
      "What happened, newest first (UTC)",
      Layout.table(
        ["When", "Who", "What", "From"],
        auditRows(view.entries, view.nameOf, view.whereabouts),
        "Nothing yet.",
      ) + view.whereabouts.credit,
    ) + `<p>${Layout.link("/admin/audit.ndjson", "Download all of it")}</p>`,
  )
