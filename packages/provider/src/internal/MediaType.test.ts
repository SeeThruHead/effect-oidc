import { assert, describe, it } from "@effect/vitest"
import { isType } from "./MediaType.ts"

describe("a type of token", () => {
  it.each([
    ["dpop+jwt", true],
    ["DPoP+JWT", true],
    ["application/dpop+jwt", true],
    ["Application/dpop+jwt", true],
    ["jwt", false],
    ["text/dpop+jwt", false],
    ["dpopapplication/+jwt", false],
    [undefined, false],
  ] as const)("%s is dpop+jwt: %s", (given, expected) => {
    assert.strictEqual(isType(given, "dpop+jwt"), expected)
    assert.strictEqual(isType(given, "application/DPOP+jwt"), expected)
  })
})
