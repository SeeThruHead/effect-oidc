import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import {
  Resource,
  ResourceId,
  Resources,
  ResourcesUnavailable,
} from "@effect-oidc/provider/resource-indicators/Resources"
import { Array, Context, Effect, Layer, Option, Schema } from "effect"

const KEY = "all"

export const ApiId = Schema.String.check(Schema.isUUID(7)).pipe(Schema.brand("ApiId"))
export type ApiId = typeof ApiId.Type

export const ApiDetails = Schema.Struct({
  name: Schema.NonEmptyString.check(Schema.isMaxLength(100)),
  identifier: ResourceId,
  scopes: Resource.fields.scopes,
})
export type ApiDetails = typeof ApiDetails.Type

export const Api = Schema.Struct({ id: ApiId, ...ApiDetails.fields })
export type Api = typeof Api.Type

const Stored = Schema.Struct({ apis: Schema.Array(Api) })

export class ApiRefused extends Schema.TaggedError<ApiRefused, { readonly brand: unique symbol }>()(
  "ApiRefused",
  { reason: Schema.String },
) {}

export class ApisUnavailable extends Schema.TaggedError<
  ApisUnavailable,
  { readonly brand: unique symbol }
>()("ApisUnavailable", { cause: Schema.Defect() }) {}

type Change = {
  readonly apis: ReadonlyArray<Api>
  readonly problem: Option.Option<string>
}

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new ApisUnavailable({ cause }))

const others = (apis: ReadonlyArray<Api>, id: ApiId): ReadonlyArray<Api> =>
  apis.filter((api) => api.id !== id)

const problemWith = (
  apis: ReadonlyArray<Api>,
  wanted: Api,
  reserved: ReadonlyArray<string>,
): Option.Option<string> => {
  const taken: ReadonlyArray<string> = [...reserved, ...apis.flatMap(({ scopes }) => scopes)]
  if (apis.some(({ identifier }) => identifier === wanted.identifier))
    return Option.some("another API has that identifier")

  return Option.map(
    Array.findFirst(wanted.scopes, (scope) => taken.includes(scope)),
    (scope) => `the scope ${scope} is already in use`,
  )
}

export class Apis extends Context.Service<
  Apis,
  {
    readonly create: (details: ApiDetails) => Effect.Effect<Api, ApiRefused | ApisUnavailable>
    readonly update: (api: Api) => Effect.Effect<void, ApiRefused | ApisUnavailable>
    readonly remove: (id: ApiId) => Effect.Effect<void, ApisUnavailable>
    readonly list: Effect.Effect<ReadonlyArray<Api>, ApisUnavailable>
  }
>()("@effect-oidc/product/Apis") {
  static readonly layer = Layer.effect(
    Apis,
    Effect.gen(function* () {
      const { scopeNames } = yield* ProviderConfig
      const secrets = yield* Secrets
      const table = yield* Table.make("apis", Stored)

      const list = unavailable(
        Effect.map(table.find(KEY), Option.match({ onNone: () => [], onSome: ({ apis }) => apis })),
      )

      const change = Effect.fnUntraced(function* (decide: (apis: ReadonlyArray<Api>) => Change) {
        yield* unavailable(table.insert(KEY, { apis: [] }, {}))
        const changed = yield* unavailable(
          table.change(KEY, ({ apis }) => {
            const next = decide(apis)

            return { value: { apis: next.apis }, result: next.problem }
          }),
        )
        const problem = Option.flatten(changed)
        if (Option.isSome(problem)) return yield* new ApiRefused({ reason: problem.value })
      })

      const create = Effect.fn("Apis.create")(function* (details: ApiDetails) {
        const id = yield* secrets.mintId((text) => ApiId.make(text))
        const api: Api = { id, ...details }
        yield* change((apis) => {
          const problem = problemWith(apis, api, scopeNames)

          return { apis: Option.isSome(problem) ? apis : [...apis, api], problem }
        })

        return api
      })

      const update = Effect.fn("Apis.update")(function* (api: Api) {
        yield* change((apis) => {
          const problem = problemWith(others(apis, api.id), api, scopeNames)
          const updated = apis.map((each) => (each.id === api.id ? api : each))

          return { apis: Option.isSome(problem) ? apis : updated, problem }
        })
      })

      const remove = Effect.fn("Apis.remove")(function* (id: ApiId) {
        yield* unavailable(change((apis) => ({ apis: others(apis, id), problem: Option.none() })))
      })

      return Apis.of({ create, update, remove, list })
    }),
  )
}

export const layerResources = Layer.effect(
  Resources,
  Effect.map(Apis, ({ list }) =>
    Resources.of({
      all: Effect.mapBoth(list, {
        onSuccess: (apis) => apis.map(({ identifier, scopes }) => ({ id: identifier, scopes })),
        onFailure: (cause) => new ResourcesUnavailable({ cause }),
      }),
    }),
  ),
)
