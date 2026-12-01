import type {
  Assignment,
  Clause,
  Condition,
  Decision,
  NumberTerm,
} from "@effect-oidc/provider/rule/Rule"
import { Array, Predicate, Record } from "effect"

export type Sort = "Bool" | "Int" | "Text"

export type Symbols = Readonly<Record<string, string>>

export type Instance<Outcome extends string> = {
  readonly declarations: ReadonlyArray<string>
  readonly is: (outcome: Outcome) => string
  readonly fact: (name: string) => string
  readonly next: (name: string) => string
}

const numberTerms = (term: NumberTerm): ReadonlyArray<readonly [string, Sort]> => [
  [term.name, "Int"],
]

const sortsIn = (condition: Condition): ReadonlyArray<readonly [string, Sort]> => {
  switch (condition._tag) {
    case "Flag":
      return [[condition.name, "Bool"]]
    case "Not":
      return sortsIn(condition.condition)
    case "All":
    case "Any":
      return condition.conditions.flatMap(sortsIn)
    case "Same":
      return [
        [condition.left, "Text"],
        [condition.right, "Text"],
      ]
    case "Equal":
    case "Less":
      return [...numberTerms(condition.left), ...numberTerms(condition.right)]
  }
}

const sortsInAssignments = (
  set: Readonly<Record<string, Assignment>>,
): ReadonlyArray<readonly [string, Sort]> =>
  Record.toEntries(set).flatMap(([name, assignment]) =>
    Predicate.isBoolean(assignment)
      ? [[name, "Bool"] as const]
      : [[name, "Int"] as const, ...numberTerms(assignment)],
  )

export const sortsOf = (decision: Decision<string>): Readonly<Record<string, Sort>> =>
  Record.fromEntries([
    ...decision.clauses.flatMap((clause) => [
      ...sortsIn(clause.when),
      ...sortsInAssignments(clause.set),
    ]),
    ...sortsInAssignments(decision.set),
  ])

export const negate = (claim: string): string => `(not ${claim})`

export const implies = (premise: string, claim: string): string => `(=> ${premise} ${claim})`

export const both = (...claims: ReadonlyArray<string>): string => `(and true ${claims.join(" ")})`

export const same = (left: string, right: string): string => `(= ${left} ${right})`

export const atLeast = (left: string, right: string): string => `(>= ${left} ${right})`

export const instantiate = <Outcome extends string>(
  decision: Decision<Outcome>,
  label: string,
  given: Symbols = {},
): Instance<Outcome> => {
  const sorts = sortsOf(decision)
  const fact = (name: string): string => given[name] ?? `|${label}.${name}|`
  const number = (term: NumberTerm): string =>
    term._tag === "Number" ? fact(term.name) : `(+ ${fact(term.name)} ${term.amount})`

  const condition = (each: Condition): string => {
    switch (each._tag) {
      case "Flag":
        return fact(each.name)
      case "Not":
        return negate(condition(each.condition))
      case "All":
        return both(...each.conditions.map(condition))
      case "Any":
        return `(or false ${each.conditions.map(condition).join(" ")})`
      case "Same":
        return same(fact(each.left), fact(each.right))
      case "Equal":
        return same(number(each.left), number(each.right))
      case "Less":
        return `(< ${number(each.left)} ${number(each.right)})`
    }
  }

  const assigned = (set: Readonly<Record<string, Assignment>>, name: string): string => {
    const assignment = set[name]
    if (assignment === undefined) return fact(name)

    return Predicate.isBoolean(assignment) ? String(assignment) : number(assignment)
  }

  const choose = (of: (clause: Pick<Clause<Outcome>, "outcome" | "set">) => string): string =>
    Array.reduceRight(
      decision.clauses,
      of({ outcome: decision.otherwise, set: decision.set }),
      (rest, clause) => `(ite ${condition(clause.when)} ${of(clause)} ${rest})`,
    )

  return {
    declarations: Record.toEntries(sorts)
      .filter(([name]) => given[name] === undefined)
      .map(([name, sort]) => `(declare-const ${fact(name)} ${sort})`),
    is: (outcome) => choose((clause) => String(clause.outcome === outcome)),
    fact,
    next: (name) => choose((clause) => assigned(clause.set, name)),
  }
}
