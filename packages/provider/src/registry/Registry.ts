import { Array, Effect, Option, Ref, Schema } from "effect"

export class DuplicateRegistration extends Schema.TaggedError<
  DuplicateRegistration,
  { readonly brand: unique symbol }
>()("DuplicateRegistration", { registry: Schema.String, entry: Schema.String }) {}

export type Registry<A> = {
  readonly add: (name: string, entry: A) => Effect.Effect<void>
  readonly find: (name: string) => Effect.Effect<Option.Option<A>>
  readonly names: Effect.Effect<ReadonlyArray<string>>
  readonly all: Effect.Effect<ReadonlyArray<A>>
}

export const make = Effect.fnUntraced(function* <A>(registry: string) {
  const entries = yield* Ref.make<ReadonlyArray<readonly [string, A]>>([])

  const made: Registry<A> = {
    add: Effect.fnUntraced(function* (name, entry) {
      const current = yield* Ref.get(entries)
      if (current.some(([taken]) => taken === name))
        return yield* Effect.die(new DuplicateRegistration({ registry, entry: name }))

      yield* Ref.set(entries, [...current, [name, entry]])
    }),
    find: (name) =>
      Effect.map(Ref.get(entries), (current) =>
        Option.map(
          Array.findFirst(current, ([taken]) => taken === name),
          ([, entry]) => entry,
        ),
      ),
    names: Effect.map(Ref.get(entries), (current) => current.map(([name]) => name)),
    all: Effect.map(Ref.get(entries), (current) => current.map(([, entry]) => entry)),
  }

  return made
})
