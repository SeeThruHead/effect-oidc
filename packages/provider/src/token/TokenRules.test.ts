import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { Scope } from "../identifier/Ids.ts"
import { scopesNamed } from "../testing/Samples.ts"
import { claimsOf, contentWith, keepsBinding, type AccessContent } from "./TokenRules.ts"

const content: AccessContent = {
  scopes: scopesNamed("openid jobs"),
  claims: { aud: "here", a: 1 },
  response: { r: 1 },
  bound: { jkt: "k" },
}

describe("a change to a token", () => {
  it("that changes nothing leaves it as it is", () => {
    assert.deepStrictEqual(contentWith(content, {}), content)
  })

  it("adds claims, fields and bindings, and takes scopes away", () => {
    assert.deepStrictEqual(
      contentWith(content, {
        scopes: scopesNamed("jobs more"),
        claims: { aud: "there", b: 2 },
        response: { s: 2 },
        bound: { "x5t#S256": "c" },
      }),
      {
        scopes: scopesNamed("jobs"),
        claims: { aud: "there", a: 1, b: 2 },
        response: { r: 1, s: 2 },
        bound: { jkt: "k", "x5t#S256": "c" },
      },
    )
  })

  it.prop("never adds a scope", [Schema.Array(Scope), Schema.Array(Scope)], ([had, asked]) => {
    const { scopes } = contentWith({ ...content, scopes: had }, { scopes: asked })

    assert.isTrue(scopes.every((scope) => had.includes(scope) && asked.includes(scope)))
  })
})

describe("a binding", () => {
  it("is kept when everything required is there, the same", () => {
    assert.isTrue(keepsBinding({}, { jkt: "k" }))
    assert.isTrue(keepsBinding({ jkt: "k" }, { jkt: "k", other: "o" }))
    assert.isFalse(keepsBinding({ jkt: "k" }, { jkt: "other" }))
    assert.isFalse(keepsBinding({ jkt: "k" }, {}))
  })

  it("is in the claims only when there is one", () => {
    assert.deepStrictEqual(claimsOf(content), { aud: "here", a: 1, cnf: { jkt: "k" } })
    assert.deepStrictEqual(claimsOf({ ...content, bound: {} }), { aud: "here", a: 1 })
  })
})
