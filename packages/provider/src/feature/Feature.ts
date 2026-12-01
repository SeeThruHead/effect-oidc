import { Array, Context, Order, Result, Schema } from "effect"

export type Entries<A> = ReadonlyArray<readonly [name: string, value: A]>

type Part = {
  readonly slot: string
  readonly entry: string
  readonly placed: (held: Context.Context<never>) => Context.Context<never>
}

export type Feature = { readonly parts: ReadonlyArray<Part> }

type Placed<A> = { readonly name: string; readonly value: A; readonly place: number }

export type Slot<A> = {
  readonly name: string
  readonly held: Context.Reference<ReadonlyArray<Placed<A>>>
  readonly entry: (name: string, value: A, place?: number) => Feature
}

const LAST = Infinity

export class DuplicateEntry extends Schema.TaggedError<
  DuplicateEntry,
  { readonly brand: unique symbol }
>()("DuplicateEntry", { slot: Schema.String, entry: Schema.String }) {
  override get message() {
    return `${this.slot} has ${this.entry} already`
  }
}

export const slot = <A>(name: string): Slot<A> => {
  const held = Context.Reference<ReadonlyArray<Placed<A>>>(
    `@effect-oidc/provider/feature/Slot/${name}`,
    {
      defaultValue: () => [],
    },
  )

  return {
    name,
    held,
    entry: (entry, value, place = LAST) => ({
      parts: [
        {
          slot: name,
          entry,
          placed: (all) =>
            Context.add(all, held, [...Context.get(all, held), { name: entry, value, place }]),
        },
      ],
    }),
  }
}

export const empty: Feature = { parts: [] }

const isSame = (one: Part, other: Part): boolean =>
  one.slot === other.slot && one.entry === other.entry

export const combine = (one: Feature, other: Feature): Result.Result<Feature, DuplicateEntry> => {
  const again = other.parts.find((part) => one.parts.some((taken) => isSame(taken, part)))
  if (again !== undefined) return Result.fail(new DuplicateEntry(again))

  return Result.succeed({ parts: [...one.parts, ...other.parts] })
}

const none: Result.Result<Feature, DuplicateEntry> = Result.succeed(empty)

export const combineAll = (
  features: ReadonlyArray<Feature>,
): Result.Result<Feature, DuplicateEntry> =>
  Array.reduce(features, none, (all, each) =>
    Result.flatMap(all, (combined) => combine(combined, each)),
  )

const byPlace = Order.mapInput(Order.Number, ({ place }: Placed<unknown>) => place)

const byName = Order.mapInput(Order.String, ({ name }: Placed<unknown>) => name)

const preferred = Order.combine(byPlace, byName)

export const entriesIn = <A>({ parts }: Feature, { held, name }: Slot<A>): Entries<A> => {
  const placed = parts
    .filter((part) => part.slot === name)
    .reduce((all, part) => part.placed(all), Context.empty())

  return Array.sort(Context.get(placed, held), preferred).map((each) => [each.name, each.value])
}
