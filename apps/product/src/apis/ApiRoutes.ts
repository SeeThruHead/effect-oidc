import { formOf } from "@effect-oidc/provider/http/HttpEndpoints"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { Effect, Layer, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { makeAdminGuard } from "../admin/AdminGuard.ts"
import { Administration } from "../admin/Administration.ts"
import * as Forms from "../admin/Forms.ts"
import { Refused } from "../api/Contract.ts"
import * as ApiPages from "./ApiPages.ts"
import { ApiId, Apis } from "./Apis.ts"

const PATH = "/admin/apis"

const apiPath = HttpRouter.schemaPathParams(Schema.Struct({ id: ApiId }))

const goTo = (path: string) => HttpServerResponse.redirect(path, { status: 303 })

type Attempt = { readonly fields: Forms.Fields; readonly problem: string | undefined }

const untouched = (fields: Forms.Fields): Attempt => ({ fields, problem: undefined })

const statusOf = ({ problem }: Attempt): number => (problem === undefined ? 200 : 400)

const posted = Effect.flatMap(HttpServerRequest.HttpServerRequest, formOf)

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const admin = yield* Administration
    const apis = yield* Apis
    const { by, change, frame, view } = yield* makeAdminGuard

    const showAll = Effect.fnUntraced(function* (attempt: Attempt) {
      const all = yield* apis.list

      return Problems.html(
        ApiPages.apisPage({ frame: frame(PATH), ...attempt, apis: all }),
        statusOf(attempt),
      )
    })

    const add = Effect.gen(function* () {
      const account = yield* by
      const fields = yield* posted
      const adding = Forms.apiFrom(fields).pipe(
        Effect.flatMap((details) => admin.createApi(account, details)),
        Effect.as(goTo(PATH)),
      )

      return yield* Effect.catchTag(adding, "Refused", ({ reason }) =>
        showAll({ fields, problem: reason }),
      )
    })

    const showOne = Effect.fnUntraced(function* (id: ApiId, attempt?: Attempt) {
      const all = yield* apis.list
      const api = all.find((each) => each.id === id)
      if (api === undefined) return yield* new Refused({ reason: "this API is gone" })
      const shown = attempt ?? untouched(Forms.apiFields(api))

      return Problems.html(ApiPages.apiPage({ frame: frame(PATH), ...shown, api }), statusOf(shown))
    })

    const save = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* apiPath
      const fields = yield* posted
      const saving = Forms.apiFrom(fields).pipe(
        Effect.flatMap((details) => admin.updateApi(account, { id, ...details })),
        Effect.as(goTo(`${PATH}/${id}`)),
      )

      return yield* Effect.catchTag(saving, "Refused", ({ reason }) =>
        showOne(id, { fields, problem: reason }),
      )
    })

    const remove = Effect.gen(function* () {
      const account = yield* by
      const { id } = yield* apiPath
      yield* admin.removeApi(account, id)

      return goTo(PATH)
    })

    yield* view(PATH, showAll(untouched([])))
    yield* change(PATH, add)
    yield* view(
      `${PATH}/:id`,
      Effect.flatMap(apiPath, ({ id }) => showOne(id)),
    )
    yield* change(`${PATH}/:id`, save)
    yield* change(`${PATH}/:id/remove`, remove)
  }),
)
