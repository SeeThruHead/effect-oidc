import { assert, describe, it } from "@effect/vitest"
import { Exit, Schema } from "effect"
import { ada, scopesNamed } from "../testing/Samples.ts"
import { releasedClaims } from "./AccountProvider.ts"
import { ClaimsRequest, pick, requestedClaims, scopeClaims } from "./Claims.ts"

const known = { email: ["email", "email_verified"], profile: ["name"] }

describe("claims", () => {
  it("of scopes are those the scopes name", () => {
    assert.deepStrictEqual(scopeClaims(scopesNamed("openid email profile"), known), [
      "email",
      "email_verified",
      "name",
    ])
  })

  it("of an account's own scopes come too", () => {
    const account = { ...ada, scopes: { email: ["email_label"], staff: ["badge"] } }
    const granted = scopesNamed("email staff")

    assert.deepStrictEqual(releasedClaims(account, granted, known), [
      "email",
      "email_verified",
      "email_label",
      "badge",
    ])
  })

  it("that were requested are for one destination", () => {
    const request = { userinfo: { name: null }, id_token: { email: { essential: true } } }

    assert.deepStrictEqual(requestedClaims(request, "userinfo"), ["name"])
    assert.deepStrictEqual(requestedClaims(request, "id_token"), ["email"])
    assert.deepStrictEqual(requestedClaims({}, "id_token"), [])
    assert.deepStrictEqual(requestedClaims(undefined, "id_token"), [])
  })

  it.prop(
    "that are picked are the named ones that are there, and never sub",
    [
      Schema.Record(Schema.Literals(["sub", "a", "b", "c"]), Schema.String),
      Schema.Array(Schema.Literals(["sub", "a", "b", "d"])),
    ],
    ([claims, names]) => {
      const picked = pick(claims, names)

      assert.sameMembers(
        Object.keys(picked),
        Object.keys(claims).filter((name) => name !== "sub" && names.some((each) => each === name)),
      )
      Object.entries(picked).map(([name, value]) =>
        assert.strictEqual(value, Object.entries(claims).find(([each]) => each === name)?.[1]),
      )
    },
  )
})

describe("a request for claims", () => {
  it.each([
    [{}, true],
    [{ userinfo: { name: null } }, true],
    [{ id_token: { acr: { essential: true, values: ["1"], value: "1" } } }, true],
    [{ id_token: { acr: "1" } }, false],
    [{ id_token: ["acr"] }, false],
  ])("%o is one: %s", (value, expected) => {
    const exit = Schema.decodeUnknownExit(ClaimsRequest)(value)

    assert.strictEqual(Exit.isSuccess(exit), expected)
  })
})
