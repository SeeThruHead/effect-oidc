import { Array, Context, Effect, Layer, Option, Ref, Result, Schema } from "effect"
import { combine, combineAll, empty, entriesIn, type Feature, type Slot } from "./Feature.ts"
import type { DuplicateEntry } from "./Feature.ts"

export class AddedTooLate extends Schema.TaggedError<
  AddedTooLate,
  { readonly brand: unique symbol }
>()("AddedTooLate", { slot: Schema.String, entry: Schema.String }) {
  override get message() {
    return `${this.slot} was read before ${this.entry} was added`
  }
}

export type FeatureError = AddedTooLate | DuplicateEntry

export type View<A> = {
  readonly all: Effect.Effect<ReadonlyArray<A>>
  readonly names: Effect.Effect<ReadonlyArray<string>>
  readonly find: (name: string) => Effect.Effect<Option.Option<A>>
}

type State = { readonly feature: Feature; readonly read: ReadonlyArray<string> }

const start: State = { feature: empty, read: [] }

const timely = ({ read }: State, feature: Feature): Result.Result<Feature, AddedTooLate> => {
  const late = feature.parts.find((part) => read.includes(part.slot))

  return late === undefined ? Result.succeed(feature) : Result.fail(new AddedTooLate(late))
}

const whole = (
  state: State,
  added: ReadonlyArray<Feature>,
): Result.Result<readonly [added: Feature, all: Feature], FeatureError> =>
  combineAll(added).pipe(
    Result.flatMap((feature) => timely(state, feature)),
    Result.flatMap((feature) =>
      Result.map(combine(state.feature, feature), (all) => [feature, all] as const),
    ),
  )

export class Features extends Context.Service<
  Features,
  {
    readonly add: (features: ReadonlyArray<Feature>) => Effect.Effect<Feature, FeatureError>
    readonly view: <A>(slot: Slot<A>) => View<A>
  }
>()("@effect-oidc/provider/feature/Features") {
  static readonly layer = Layer.effect(
    Features,
    Effect.gen(function* () {
      const state = yield* Ref.make(start)

      const add = Effect.fn("Features.add")(function* (features: ReadonlyArray<Feature>) {
        const added = yield* Ref.modify(state, (current) => {
          const result = whole(current, features)

          return [
            Result.map(result, ([feature]) => feature),
            Result.match(result, {
              onFailure: () => current,
              onSuccess: ([, feature]) => ({ ...current, feature }),
            }),
          ]
        })

        return yield* Effect.fromResult(added)
      })

      const view = <A>(slot: Slot<A>): View<A> => {
        const entries = Ref.modify(state, (current) => [
          entriesIn(current.feature, slot),
          { ...current, read: Array.union(current.read, [slot.name]) },
        ])

        return {
          all: Effect.map(entries, (each) => each.map(([, value]) => value)),
          names: Effect.map(entries, (each) => each.map(([name]) => name)),
          find: (name) =>
            Effect.map(entries, (each) =>
              Option.map(
                Array.findFirst(each, ([taken]) => taken === name),
                ([, value]) => value,
              ),
            ),
        }
      }

      return Features.of({ add, view })
    }),
  )
}

export const view = <A>(slot: Slot<A>) => Effect.map(Features, (features) => features.view(slot))

export const add = (features: ReadonlyArray<Feature>) =>
  Effect.flatMap(Features, (all) => all.add(features))

export const layer = <Self, E, R>(
  key: Context.Key<Self, Feature>,
  make: Effect.Effect<ReadonlyArray<Feature>, E, R>,
) => Layer.effect(key, Effect.flatMap(make, add))
