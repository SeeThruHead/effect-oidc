import { Array, Option, Record } from "effect"

export type Value = boolean | number | string

export type Facts = Readonly<Record<string, Value>>

type NamesOf<F, V extends Value> = { [K in keyof F]: F[K] extends V ? K : never }[keyof F] & string

export type NumberTerm =
  | { readonly _tag: "Number"; readonly name: string }
  | { readonly _tag: "Plus"; readonly name: string; readonly amount: number }

export type Condition =
  | { readonly _tag: "Always" }
  | { readonly _tag: "Flag"; readonly name: string }
  | { readonly _tag: "Not"; readonly condition: Condition }
  | { readonly _tag: "All"; readonly conditions: ReadonlyArray<Condition> }
  | { readonly _tag: "Any"; readonly conditions: ReadonlyArray<Condition> }
  | { readonly _tag: "Same"; readonly left: string; readonly right: string }
  | { readonly _tag: "Equal"; readonly left: NumberTerm; readonly right: NumberTerm }
  | { readonly _tag: "Less"; readonly left: NumberTerm; readonly right: NumberTerm }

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

export const always: Condition = { _tag: "Always" }

export const not = (condition: Condition): Condition => ({ _tag: "Not", condition })

export const all = (...conditions: ReadonlyArray<Condition>): Condition => ({
  _tag: "All",
  conditions,
})

export const any = (...conditions: ReadonlyArray<Condition>): Condition => ({
  _tag: "Any",
  conditions,
})

export const on = <F extends Facts>() => {
  const number = (name: NamesOf<F, number>): NumberTerm => ({ _tag: "Number", name })

  return {
    number,
    plus: (name: NamesOf<F, number>, amount: number): NumberTerm => ({
      _tag: "Plus",
      name,
      amount,
    }),
    flag: (name: NamesOf<F, boolean>): Condition => ({ _tag: "Flag", name }),
    same: (left: NamesOf<F, string>, right: NamesOf<F, string>): Condition => ({
      _tag: "Same",
      left,
      right,
    }),
    equal: (left: NamesOf<F, number>, right: NamesOf<F, number>): Condition => ({
      _tag: "Equal",
      left: number(left),
      right: number(right),
    }),
    less: (left: NamesOf<F, number>, right: NamesOf<F, number>): Condition => ({
      _tag: "Less",
      left: number(left),
      right: number(right),
    }),
  }
}

const numberOf = (term: NumberTerm, facts: Facts): number =>
  Number(facts[term.name]) + (term._tag === "Plus" ? term.amount : 0)

export const holds = (condition: Condition, facts: Facts): boolean => {
  switch (condition._tag) {
    case "Always":
      return true
    case "Flag":
      return facts[condition.name] === true
    case "Not":
      return !holds(condition.condition, facts)
    case "All":
      return condition.conditions.every((each) => holds(each, facts))
    case "Any":
      return condition.conditions.some((each) => holds(each, facts))
    case "Same":
      return facts[condition.left] === facts[condition.right]
    case "Equal":
      return numberOf(condition.left, facts) === numberOf(condition.right, facts)
    case "Less":
      return numberOf(condition.left, facts) < numberOf(condition.right, facts)
  }
}

const assigned = (assignment: Assignment, facts: Facts): Value =>
  typeof assignment === "boolean" ? assignment : numberOf(assignment, facts)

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
