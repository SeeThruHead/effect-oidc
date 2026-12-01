import { escape } from "@effect-oidc/provider/http/Html"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { Effect, Layer } from "effect"
import { makeAdminGuard } from "../admin/AdminGuard.ts"
import * as Layout from "../pages/Layout.ts"
import { stepText, type Plan } from "./DirectoryPlan.ts"
import { DirectorySync } from "./DirectorySync.ts"

const PATH = "/admin/directory"

const list = (texts: ReadonlyArray<string>, empty: string): string =>
  texts.length === 0
    ? `<p>${escape(empty)}</p>`
    : `<ul>${texts.map((text) => `<li>${escape(text)}</li>`).join("")}</ul>`

export const directoryPage = (
  frame: Layout.Frame,
  view: { readonly title: string; readonly plan: Plan },
): string =>
  Layout.layout(
    frame,
    "Directory",
    Layout.section(view.title, list(view.plan.steps.map(stepText), "Nothing to change.")) +
      Layout.section("Notes", list(view.plan.notes, "None.")) +
      Layout.section("Actions", Layout.action(PATH, "Sync now", "main")),
  )

const problemPage = (frame: Layout.Frame, problem: string): string =>
  Layout.layout(frame, "Directory", `<section>${Layout.problemLine(problem)}</section>`)

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const guard = yield* makeAdminGuard
    const sync = yield* DirectorySync
    const frame = guard.frame(PATH)

    const shown = (title: string, planning: typeof sync.preview) =>
      planning.pipe(
        Effect.map((plan) => Problems.html(directoryPage(frame, { title, plan }), 200)),
        Effect.catchTag("DirectoryUnavailable", ({ message }) =>
          Effect.succeed(Problems.html(problemPage(frame, message), 502)),
        ),
      )

    yield* guard.view(PATH, shown("What a sync would change", sync.preview))
    yield* guard.change(PATH, shown("What was changed", sync.run))
  }),
)
