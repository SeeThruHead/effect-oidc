import { Scope } from "../identifier/Ids.ts"
import { Array, Context, Effect, Layer, Option, Schema } from "effect"

const isAbsolute = (text: string): boolean => URL.canParse(text) && !text.includes("#")

export const ResourceId = Schema.String.check(
  Schema.isPattern(/^[\x21-\x7e]+$/),
  Schema.isMaxLength(1024),
  Schema.makeFilter(isAbsolute, { expected: "an absolute URI without a fragment" }),
).pipe(Schema.brand("ResourceId"))
export type ResourceId = typeof ResourceId.Type

export const Resource = Schema.Struct({
  id: ResourceId,
  scopes: Schema.NonEmptyArray(Scope),
})
export type Resource = typeof Resource.Type

export class ResourcesUnavailable extends Schema.TaggedError<
  ResourcesUnavailable,
  { readonly brand: unique symbol }
>()("ResourcesUnavailable", { cause: Schema.Defect() }) {}

export class SharedScope extends Schema.TaggedError<
  SharedScope,
  { readonly brand: unique symbol }
>()("SharedScope", { scopes: Schema.Array(Schema.String) }) {
  override get message() {
    return `more than one resource has ${this.scopes.join(", ")}`
  }
}

const sharedBetween = (resources: ReadonlyArray<Resource>): ReadonlyArray<Scope> => {
  const all = resources.flatMap(({ scopes }) => Array.dedupe(scopes))

  return Array.dedupe(all.filter((scope, at) => all.indexOf(scope) !== at))
}

export class Resources extends Context.Service<
  Resources,
  { readonly all: Effect.Effect<ReadonlyArray<Resource>, ResourcesUnavailable> }
>()("@effect-oidc/provider/resource-indicators/Resources") {
  static readonly layerStatic = (resources: ReadonlyArray<Resource>) =>
    Layer.effect(
      Resources,
      Effect.gen(function* () {
        const shared = sharedBetween(resources)
        if (shared.length > 0) return yield* new SharedScope({ scopes: shared })

        return Resources.of({ all: Effect.succeed(resources) })
      }),
    )
}

export const named = (
  resources: ReadonlyArray<Resource>,
  id: ResourceId,
): Option.Option<Resource> => Array.findFirst(resources, (resource) => resource.id === id)
