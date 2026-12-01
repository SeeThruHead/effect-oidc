import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { all, any, decide, holds, not, on, type Condition, type Decision } from "./Rule.ts"

type Facts = {
  readonly open: boolean
  readonly locked: boolean
  readonly count: number
  readonly limit: number
  readonly owner: string
  readonly visitor: string
}

const facts = on<Facts>()

const given: Facts = {
  open: true,
  locked: false,
  count: 1,
  limit: 2,
  owner: "ada",
  visitor: "ada",
}

const yes = facts.flag("open")

const no = facts.flag("locked")

describe("a condition", () => {
  it.each<readonly [string, Condition, boolean]>([
    ["a flag that is set", yes, true],
    ["a flag that is not", no, false],
    ["not", not(yes), false],
    ["all of them", all(yes, not(no)), true],
    ["all but one", all(yes, no), false],
    ["all of none", all(), true],
    ["any of them", any(no, yes), true],
    ["any of those that fail", any(no, no), false],
    ["any of none", any(), false],
    ["the same text", facts.same("owner", "visitor"), true],
    ["equal numbers", facts.equal("count", "limit"), false],
    ["a lesser number", facts.less("count", "limit"), true],
    ["a number that is not less", facts.less("limit", "count"), false],
  ])("holds or not: %s", (_, condition, expected) => {
    assert.strictEqual(holds(condition, given), expected)
  })

  it("compares what the facts say", () => {
    assert.isFalse(holds(facts.same("owner", "visitor"), { ...given, visitor: "bob" }))
    assert.isTrue(holds(facts.equal("count", "limit"), { ...given, limit: 1 }))
    assert.isFalse(holds(facts.less("count", "limit"), { ...given, limit: 1 }))
  })

  it("adds to a number", () => {
    const next: Condition = {
      _tag: "Equal",
      left: facts.plus("count", 1),
      right: facts.number("limit"),
    }

    assert.isTrue(holds(next, given))
    assert.isFalse(holds(next, { ...given, count: 2 }))
  })
})

const decision: Decision<"Locked" | "Full" | "Entered"> = {
  clauses: [
    { when: facts.flag("locked"), outcome: "Locked", set: {} },
    { when: not(facts.less("count", "limit")), outcome: "Full", set: { open: false } },
  ],
  otherwise: "Entered",
  set: { count: facts.plus("count", 1), locked: true },
}

describe("a decision", () => {
  it("takes the first clause that holds, and sets what it says", () => {
    const full = { ...given, count: 2 }

    assert.deepStrictEqual(decide(decision, { ...full, locked: true }), {
      outcome: "Locked",
      facts: { ...full, locked: true },
    })
    assert.deepStrictEqual(decide(decision, full), {
      outcome: "Full",
      facts: { ...full, open: false },
    })
  })

  it("has an outcome for when none does", () => {
    assert.deepStrictEqual(decide(decision, given), {
      outcome: "Entered",
      facts: { ...given, count: 2, locked: true },
    })
  })

  it.prop(
    "lets no more in than there is room for",
    [Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 9 })), Schema.Boolean],
    ([count, locked]) => {
      const { facts: after, outcome } = decide(decision, { ...given, count, locked })

      assert.strictEqual(outcome === "Entered", !locked && count < given.limit)
      assert.strictEqual(after.count, outcome === "Entered" ? count + 1 : count)
    },
  )
})
