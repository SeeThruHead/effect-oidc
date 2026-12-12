import { Array, Data, Option, Predicate, Record } from "effect"

export type Value = boolean | number | string

export type Facts = Readonly<Record<string, Value>>

type NamesOf<F, V extends Value> = { [K in keyof F]: F[K] extends V ? K : never }[keyof F] & string

export type NumberTerm = Data.TaggedEnum<{
  Number: { readonly name: string }
  Plus: { readonly name: string; readonly amount: number }
}>

export const NumberTerm = Data.taggedEnum<NumberTerm>()

export type Condition = Data.TaggedEnum<{
  Flag: { readonly name: string }
  Not: { readonly condition: Condition }
  All: { readonly conditions: ReadonlyArray<Condition> }
  Any: { readonly conditions: ReadonlyArray<Condition> }
  Same: { readonly left: string; readonly right: string }
  Equal: { readonly left: NumberTerm; readonly right: NumberTerm }
  Less: { readonly left: NumberTerm; readonly right: NumberTerm }
}>

export const Condition = Data.taggedEnum<Condition>()

export type Assignment = boolean | NumberTerm

export type Clause<Outcome extends string> = {
  readonly when: Condition
  readonly outcome: Outcome
  readonly set: Readonly<Record<string, Assignment>>
}

export type Decision<Outcome extends string> = {
  readonly clauses: ReadonlyArray<Clause<Outcome>>
  readonly otherwise: Outcome
  readonly set: Readonly<Record<string, Assignment>>
}

export const not = (condition: Condition): Condition => Condition.Not({ condition })

export const all = (...conditions: ReadonlyArray<Condition>): Condition =>
  Condition.All({ conditions })

export const any = (...conditions: ReadonlyArray<Condition>): Condition =>
  Condition.Any({ conditions })

export const on = <F extends Facts>() => {
  const number = (name: NamesOf<F, number>): NumberTerm => NumberTerm.Number({ name })

  return {
    number,
    plus: (name: NamesOf<F, number>, amount: number): NumberTerm =>
      NumberTerm.Plus({ name, amount }),
    flag: (name: NamesOf<F, boolean>): Condition => Condition.Flag({ name }),
    same: (left: NamesOf<F, string>, right: NamesOf<F, string>): Condition =>
      Condition.Same({ left, right }),
    equal: (left: NamesOf<F, number>, right: NamesOf<F, number>): Condition =>
      Condition.Equal({ left: number(left), right: number(right) }),
    less: (left: NamesOf<F, number>, right: NamesOf<F, number>): Condition =>
      Condition.Less({ left: number(left), right: number(right) }),
  }
}

const added = NumberTerm.$match({ Number: () => 0, Plus: ({ amount }) => amount })

const numberOf = (term: NumberTerm, facts: Facts): number => Number(facts[term.name]) + added(term)

export const holds = (condition: Condition, facts: Facts): boolean =>
  Condition.$match(condition, {
    Flag: ({ name }) => facts[name] === true,
    Not: (each) => !holds(each.condition, facts),
    All: ({ conditions }) => conditions.every((each) => holds(each, facts)),
    Any: ({ conditions }) => conditions.some((each) => holds(each, facts)),
    Same: ({ left, right }) => facts[left] === facts[right],
    Equal: ({ left, right }) => numberOf(left, facts) === numberOf(right, facts),
    Less: ({ left, right }) => numberOf(left, facts) < numberOf(right, facts),
  })

const assigned = (assignment: Assignment, facts: Facts): Value =>
  Predicate.isBoolean(assignment) ? assignment : numberOf(assignment, facts)

export type Verdict<Outcome extends string, F extends Facts> = {
  readonly outcome: Outcome
  readonly facts: F
}

export const decide = <Outcome extends string, F extends Facts>(
  decision: Decision<Outcome>,
  facts: F,
): Verdict<Outcome, F> => {
  const { outcome, set } = Option.getOrElse(
    Array.findFirst(decision.clauses, (clause) => holds(clause.when, facts)),
    () => ({ outcome: decision.otherwise, set: decision.set }),
  )

  return { outcome, facts: { ...facts, ...Record.map(set, (each) => assigned(each, facts)) } }
}
