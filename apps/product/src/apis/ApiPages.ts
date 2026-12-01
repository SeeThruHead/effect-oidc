import { escape } from "@effect-oidc/provider/http/Html"
import type { Fields } from "../admin/Forms.ts"
import * as Layout from "../pages/Layout.ts"
import type { Api } from "./Apis.ts"

type Shown = {
  readonly frame: Layout.Frame
  readonly problem: string | undefined
  readonly fields: Fields
}

const apiFields = (fields: Fields): string =>
  [
    Layout.input(fields, "name", "Name", "required"),
    Layout.input(fields, "identifier", "Identifier, usually its address", "required"),
    Layout.lines(fields, "scopes", "Scopes, one per line"),
  ].join("")

export const apisPage = (view: Shown & { readonly apis: ReadonlyArray<Api> }): string =>
  Layout.layout(
    view.frame,
    "APIs",
    Layout.section(
      "All APIs",
      Layout.table(
        ["Name", "Identifier", "Scopes"],
        view.apis.map(({ id, identifier, name, scopes }) => [
          Layout.link(`/admin/apis/${id}`, name),
          `<code>${escape(identifier)}</code>`,
          escape(scopes.join(" ")),
        ]),
        "No APIs yet.",
      ),
    ) +
      Layout.section(
        "Add an API",
        Layout.form({
          action: "/admin/apis",
          submit: "Add",
          problem: view.problem,
          body: apiFields(view.fields),
        }),
      ),
  )

export const apiPage = (view: Shown & { readonly api: Api }): string => {
  const path = `/admin/apis/${view.api.id}`

  return Layout.layout(
    view.frame,
    view.api.name,
    Layout.section(
      "Details",
      Layout.form({
        action: path,
        submit: "Save",
        problem: view.problem,
        body: apiFields(view.fields),
      }),
    ) + Layout.section("Actions", Layout.action(`${path}/remove`, "Remove this API", "danger")),
  )
}
