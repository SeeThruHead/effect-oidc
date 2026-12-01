import { ClientId } from "@effect-oidc/provider/identifier/Ids"
import { WebUrl } from "@effect-oidc/provider/identifier/Uris"
import { escape } from "@effect-oidc/provider/http/Html"
import { formOf } from "@effect-oidc/provider/http/HttpEndpoints"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { DateTime, Effect, Layer, Option, Redacted, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { makeAdminGuard } from "../admin/AdminGuard.ts"
import * as Forms from "../admin/Forms.ts"
import { Refused } from "../api/Contract.ts"
import { Clients, type ClientView } from "../clients/Clients.ts"
import * as Layout from "../pages/Layout.ts"
import { AppProvisioning, type LastRun, type TargetView } from "./AppProvisioning.ts"

const appPath = HttpRouter.schemaPathParams(Schema.Struct({ id: ClientId }))

const pathOf = (id: ClientId): string => `/admin/apps/${encodeURIComponent(id)}/provisioning`

const goBack = (id: ClientId) => HttpServerResponse.redirect(pathOf(id), { status: 303 })

const decodeUrl = Schema.decodeUnknownEffect(WebUrl)

const changeFrom = Effect.fnUntraced(function* (fields: Forms.Fields) {
  const endpoint = yield* decodeUrl(Forms.valueOf(fields, "endpoint").trim()).pipe(
    Effect.mapError(() => new Refused({ reason: "the address must be a secure one" })),
  )
  const token = Forms.valueOf(fields, "token").trim()

  return {
    endpoint,
    token: token === "" ? Option.none() : Option.some(Redacted.make(token)),
  }
})

const lastRunText = ({ at, changes, problems }: LastRun): string =>
  `<p>${escape(DateTime.formatIso(at))}: ${changes} changes, ${problems.length} problems.</p><ul>${problems.map((problem) => `<li>${escape(problem)}</li>`).join("")}</ul>`

const currentSections = (path: string, { last }: TargetView): string =>
  Layout.section(
    "Last run",
    Option.match(last, { onNone: () => "<p>It has not run yet.</p>", onSome: lastRunText }),
  ) +
  Layout.section(
    "Actions",
    `<div class="actions">${Layout.action(`${path}/run`, "Run now")}${Layout.action(`${path}/stop`, "Stop provisioning", "danger")}</div>`,
  )

export const provisioningPage = (view: {
  readonly frame: Layout.Frame
  readonly app: ClientView
  readonly target: Option.Option<TargetView>
  readonly fields: Forms.Fields
  readonly problem: string | undefined
}): string => {
  const path = pathOf(view.app.id)

  return Layout.layout(
    view.frame,
    `${view.app.settings.name}: provisioning`,
    Layout.section(
      "Where to",
      `<p>The people and groups that may use this app are sent to it over SCIM every hour. Anyone who loses access is deactivated there. Accounts the app already has are never taken over.</p>${Layout.form(
        {
          action: path,
          submit: "Save",
          problem: view.problem,
          body:
            Layout.input(view.fields, "endpoint", "SCIM address", 'type="url" required') +
            Layout.input(
              [],
              "token",
              "Token (leave empty to keep the one it has)",
              'type="password"',
            ),
        },
      )}`,
    ) +
      Option.match(view.target, {
        onNone: () => "",
        onSome: (target) => currentSections(path, target),
      }),
  )
}

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const clients = yield* Clients
    const guard = yield* makeAdminGuard
    const provisioning = yield* AppProvisioning
    const frame = guard.frame("/admin/apps")

    const show = Effect.fnUntraced(function* (
      id: ClientId,
      attempt: Option.Option<{ readonly fields: Forms.Fields; readonly problem: string }>,
    ) {
      const apps = yield* clients.list
      const app = apps.find((each) => each.id === id)
      if (app === undefined) return yield* new Refused({ reason: "this app is gone" })
      const target = yield* provisioning.find(id)
      const endpoint = Option.match(target, { onNone: () => "", onSome: (known) => known.endpoint })
      const shown = Option.getOrElse(attempt, () => ({
        fields: [["endpoint", endpoint] as const],
        problem: undefined,
      }))

      return Problems.html(
        provisioningPage({ frame, app, target, ...shown }),
        Option.isNone(attempt) ? 200 : 400,
      )
    })

    const save = Effect.gen(function* () {
      const by = yield* guard.by
      const { id } = yield* appPath
      const request = yield* HttpServerRequest.HttpServerRequest
      const fields = yield* formOf(request)
      yield* clients.find(id)
      const saving = changeFrom(fields).pipe(
        Effect.flatMap((change) => provisioning.save(by, id, change)),
        Effect.as(goBack(id)),
      )

      return yield* Effect.catchTag(saving, "Refused", ({ reason }) =>
        show(id, Option.some({ fields, problem: reason })),
      )
    })

    const run = Effect.gen(function* () {
      const { id } = yield* appPath
      yield* provisioning.run(id)

      return goBack(id)
    })

    const stop = Effect.gen(function* () {
      const by = yield* guard.by
      const { id } = yield* appPath
      yield* provisioning.stop(by, id)

      return goBack(id)
    })

    yield* guard.view(
      "/admin/apps/:id/provisioning",
      Effect.flatMap(appPath, ({ id }) => show(id, Option.none())),
    )
    yield* guard.change("/admin/apps/:id/provisioning", save)
    yield* guard.change("/admin/apps/:id/provisioning/run", run)
    yield* guard.change("/admin/apps/:id/provisioning/stop", stop)
  }),
)
