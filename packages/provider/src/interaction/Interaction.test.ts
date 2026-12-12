import { assert, describe, it } from "@effect/vitest"
import { AccountId } from "../identifier/Ids.ts"
import { accountOf, againOf, Question } from "./Interaction.ts"

const ada = AccountId.make("ada")

describe("a question", () => {
  it("asks again only when signing in over someone", () => {
    assert.strictEqual(againOf(Question.cases.Login.make({ current: ada })), ada)
    assert.isUndefined(againOf(Question.cases.Login.make({})))
    assert.isUndefined(againOf(Question.cases.Account.make({ current: ada })))
    assert.isUndefined(againOf(Question.cases.Consent.make({ account: ada })))
  })

  it("names the account it is about", () => {
    assert.isUndefined(accountOf(Question.cases.Login.make({})))
    assert.strictEqual(accountOf(Question.cases.Account.make({ current: ada })), ada)
    assert.strictEqual(accountOf(Question.cases.Consent.make({ account: ada })), ada)
  })
})
