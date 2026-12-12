import {
  Condition,
  NumberTerm,
  type Assignment,
  type Clause,
  type Decision,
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

const sortsIn = (condition: Condition): ReadonlyArray<readonly [string, Sort]> =>
  Condition.$match(condition, {
    Flag: ({ name }) => [[name, "Bool"] as const],
    Not: (each) => sortsIn(each.condition),
    All: ({ conditions }) => conditions.flatMap(sortsIn),
    Any: ({ conditions }) => conditions.flatMap(sortsIn),
    Same: ({ left, right }) => [[left, "Text"] as const, [right, "Text"] as const],
    Equal: ({ left, right }) => [...numberTerms(left), ...numberTerms(right)],
    Less: ({ left, right }) => [...numberTerms(left), ...numberTerms(right)],
  })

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
  const number = NumberTerm.$match({
    Number: ({ name }) => fact(name),
    Plus: ({ name, amount }) => `(+ ${fact(name)} ${amount})`,
  })

  const condition = (each: Condition): string =>
    Condition.$match(each, {
      Flag: ({ name }) => fact(name),
      Not: (negated) => negate(condition(negated.condition)),
      All: ({ conditions }) => both(...conditions.map(condition)),
      Any: ({ conditions }) => `(or false ${conditions.map(condition).join(" ")})`,
      Same: ({ left, right }) => same(fact(left), fact(right)),
      Equal: ({ left, right }) => same(number(left), number(right)),
      Less: ({ left, right }) => `(< ${number(left)} ${number(right)})`,
    })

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
