import { assert, describe, it } from "@effect/vitest"
import { sameAddress, sameName } from "./Sameness.ts"

describe("a name", () => {
  it("is the same however its parts are spaced", () => {
    assert.isTrue(sameName("CN = a , O=c", "CN=a,O=c"))
    assert.isTrue(sameName("CN=a + UID=b", "CN=a+UID=b"))
  })

  it("is another when a mark in it is escaped, or a word differs", () => {
    assert.isFalse(sameName("CN=a\\, O=c", "CN=a,O=c"))
    assert.isFalse(sameName("CN=a\\, b", "CN=a\\,b"))
    assert.isFalse(sameName("CN=a b", "CN=ab"))
  })
})

describe("an address", () => {
  it("is the same however it is written", () => {
    assert.isTrue(sameAddress("2001:DB8:0::1", "2001:db8::1"))
    assert.isTrue(sameAddress("192.0.2.1", "192.0.2.1"))
  })

  it("that cannot be read is only itself", () => {
    assert.isFalse(sameAddress("x y", "192.0.2.1"))
    assert.isFalse(sameAddress("192.0.2.1", "192.0.2.2"))
    assert.isTrue(sameAddress("x y", "x y"))
  })
})
